#!/usr/bin/env python3

import re

import click

import utilities_common.cli as clicommon

from config.validated_config_db_connector import ValidatedConfigDBConnector

BUFFER_POOL_TABLE = 'BUFFER_POOL'
BUFFER_PROFILE_TABLE = 'BUFFER_PROFILE'
BUFFER_PG_TABLE = 'BUFFER_PG'
BUFFER_QUEUE_TABLE = 'BUFFER_QUEUE'
DEVICE_METADATA_TABLE = 'DEVICE_METADATA'

# theoretical max of a single pool/profile size (262144 cell x 256B)
BUFFER_SIZE_MAX = 67108864
# platform-adaptive cap for total same-direction pool size (229736 cell x 256B; qos_wred.py keeps a copy - update both)
BUFFER_POOL_SIZE_TOTAL_MAX = 58812416
# max pools per direction (ingress/egress counted separately)
BUFFER_POOL_MAX_PER_DIRECTION = 2
DYNAMIC_TH_MIN = -7
DYNAMIC_TH_MAX = 3

QUEUE_LIST_RE = re.compile(r'^\d+(-\d+)?(,\d+(-\d+)?)*$')
PG_LIST_RE = re.compile(r'^\d+(-\d+)?(,\d+(-\d+)?)*$')
INTERFACE_LIST_RE = re.compile(r'\S+(,\S+)*')


# buffer CLI requires traditional buffer model
def check_buffer_model(cfg_db):
    ctx = click.get_current_context()
    entry = cfg_db.get_entry(DEVICE_METADATA_TABLE, 'localhost') or {}
    if entry.get('buffer_model') != 'traditional':
        ctx.fail('This command is designed for a system with traditional buffer mode')


def check_pool_exists(cfg_db, name):
    ctx = click.get_current_context()
    if not cfg_db.get_entry(BUFFER_POOL_TABLE, name):
        ctx.fail("Buffer pool '{}' not found; create it first".format(name))


def check_profile_exists(cfg_db, name):
    ctx = click.get_current_context()
    if not cfg_db.get_entry(BUFFER_PROFILE_TABLE, name):
        ctx.fail("Buffer profile '{}' not found; create it first".format(name))


# called only for NEW pools
def check_pool_count(cfg_db, pool_type):
    ctx = click.get_current_context()
    table = cfg_db.get_table(BUFFER_POOL_TABLE) or {}
    same_dir = [v for v in table.values() if isinstance(v, dict) and v.get('type') == pool_type]
    if len(same_dir) >= BUFFER_POOL_MAX_PER_DIRECTION:
        ctx.fail("Too many {} buffer pools (max {} per direction)".format(
            pool_type, BUFFER_POOL_MAX_PER_DIRECTION))


# reverse-scan BUFFER_PROFILE pool refs (blocks deletion)
def get_pool_references(cfg_db, name):
    refs = []
    for key, entry in (cfg_db.get_table(BUFFER_PROFILE_TABLE) or {}).items():
        if isinstance(entry, dict) and entry.get('pool') == name:
            refs.append('BUFFER_PROFILE|' + (key if isinstance(key, str) else '|'.join(key)))
    return refs


# reverse-scan BUFFER_PG/BUFFER_QUEUE profile refs (blocks deletion)
def get_profile_references(cfg_db, name):
    refs = []
    for table in (BUFFER_PG_TABLE, BUFFER_QUEUE_TABLE):
        for key, entry in (cfg_db.get_table(table) or {}).items():
            if isinstance(entry, dict) and entry.get('profile') == name:
                refs.append(table + '|' + (key if isinstance(key, str) else '|'.join(key)))
    return refs


# pre-check interfaces: physical PORT only, PortChannel is rejected as a type error
def check_interfaces_exist(cfg_db, interfaces):
    ctx = click.get_current_context()
    for interface in interfaces:
        if cfg_db.get_entry('PORT', interface):
            continue
        if cfg_db.get_entry('PORTCHANNEL', interface):
            ctx.fail("Interface '{}' is not a physical port".format(interface))
        ctx.fail("Interface '{}' not found".format(interface))


# validate then split; embedded spaces are rejected
def split_interface_list(interface_list):
    ctx = click.get_current_context()
    if not INTERFACE_LIST_RE.fullmatch(interface_list):
        ctx.fail("Invalid interface list '{}' — expected a comma-separated interface list "
                       "with no spaces, each item an interface "
                       "(e.g. Ethernet0,Ethernet1)".format(interface_list))
    return interface_list.split(',')


# '1,3-5' -> [1, 3, 4, 5]
def expand_queue_list(queue_list):
    queue_ids = []
    for part in queue_list.split(','):
        if '-' in part:
            lo, hi = (int(x) for x in part.split('-'))
            queue_ids.extend(range(lo, hi + 1))
        else:
            queue_ids.append(int(part))
    return queue_ids


# '1,3' -> [1, 3]
def expand_pg_list(pg_list):
    pg_ids = []
    for part in pg_list.split(','):
        if '-' in part:
            lo, hi = (int(x) for x in part.split('-'))
            pg_ids.extend(range(lo, hi + 1))
        else:
            pg_ids.append(int(part))
    return pg_ids


# merge ids into consecutive [lo, hi] ranges
def _merge_queue_ranges(queue_list):
    out = []
    for q in sorted(set(queue_list)):
        if out and q == out[-1][1] + 1:
            out[-1][1] = q
        else:
            out.append([q, q])
    return out


# merge ids into consecutive [lo, hi] ranges
def _merge_pg_ranges(pg_list):
    out = []
    for q in sorted(set(pg_list)):
        if out and q == out[-1][1] + 1:
            out[-1][1] = q
        else:
            out.append([q, q])
    return out


# entry_id: queue id (BUFFER_QUEUE) or pg id (BUFFER_PG)
# single-key first; else rewrite the covering range key minus this entry
def _unbind_buffer_entry(db, cfg_db, table, interface, entry_id):
    ctx = click.get_current_context()
    entry_id = int(entry_id)
    single = f'{interface}|{entry_id}'
    entry = db.cfgdb.get_entry(table, single)
    if entry and entry.get('profile'):
        try:
            cfg_db.set_entry(table, single, None)
        except ValueError as e:
            ctx.fail("Invalid ConfigDB. Error: {}".format(e))
        return
    for raw_key, buf_entry in (db.cfgdb.get_table(table) or {}).items():
        # get_table returns tuple keys for multi-segment rows
        key = '|'.join(raw_key) if isinstance(raw_key, tuple) else raw_key
        if not key.startswith(f'{interface}|'):
            continue
        idx = key[len(interface) + 1:]
        m = re.fullmatch(r'(\d+)-(\d+)', idx)
        if not m:
            continue
        lo, hi = int(m.group(1)), int(m.group(2))
        if not lo <= entry_id <= hi:
            continue
        profile = (buf_entry or {}).get('profile')
        remaining = [x for x in range(lo, hi + 1) if x != entry_id]
        merge = _merge_pg_ranges if table == BUFFER_PG_TABLE else _merge_queue_ranges
        try:
            cfg_db.set_entry(table, key, None)
            for lo2, hi2 in merge(remaining):
                k = f'{interface}|{lo2}' if lo2 == hi2 else f'{interface}|{lo2}-{hi2}'
                if profile:
                    cfg_db.set_entry(table, k, {'profile': profile})
        except ValueError as e:
            ctx.fail("Invalid ConfigDB. Error: {}".format(e))
        return


# plugin-local qos group: subgroups hang here; register merges them into the
# native qos group from config/main.py (or attaches this group if cli has none)
@click.group()
def qos():
    """QoS-related configuration tasks"""
    pass


@qos.group('buffer')
def buffer():
    """Configuration for QoS buffers"""
    pass


@buffer.group()
def pool():
    """Configuration for buffer pools"""
    pass


@pool.group('add')
def buffer_pool_add():
    """Add a buffer pool (ingress or egress)"""
    pass


# type create-only; referenced pools frozen; count check only for NEW pools
def _check_pool_add(db, name, direction, existing):
    ctx = click.get_current_context()
    check_buffer_model(db.cfgdb)
    if existing:
        if existing.get('type') != direction:
            ctx.fail("Buffer pool type is create-only; delete and recreate it")
        refs = get_pool_references(db.cfgdb, name)
        if refs:
            ctx.fail("Buffer pool '{}' is referenced by {}, unapply first".format(
                name, ', '.join(sorted(refs))))
    else:
        check_pool_count(db.cfgdb, direction)


# total size of pools in one direction must not exceed the platform-adaptive limit
def _check_pool_size_total(cfg_db, name, direction, size):
    ctx = click.get_current_context()
    pools = cfg_db.get_table(BUFFER_POOL_TABLE) or {}
    total = int(size)
    for pool_name, entry in pools.items():
        if pool_name != name and entry.get('type') == direction and 'size' in entry:
            total += int(entry['size'])
    if total > BUFFER_POOL_SIZE_TOTAL_MAX:
        ctx.fail("Total size of '{}' pools would be {}, exceeding the platform limit {}".format(
            direction, total, BUFFER_POOL_SIZE_TOTAL_MAX))


@buffer_pool_add.command('ingress')
@click.argument('name', metavar='<name>', required=True)
@click.argument('size', metavar='<size 0-67108864>', type=click.IntRange(0, BUFFER_SIZE_MAX))
@click.option('--xoff', type=click.IntRange(0, BUFFER_SIZE_MAX),
              help='xoff size in bytes (default 0)')
@clicommon.pass_db
def buffer_pool_add_ingress(db, name, size, xoff):
    """Add or update an ingress buffer pool"""
    ctx = click.get_current_context()
    existing = db.cfgdb.get_entry(BUFFER_POOL_TABLE, name)
    _check_pool_add(db, name, 'ingress', existing)
    _check_pool_size_total(db.cfgdb, name, 'ingress', size)
    fields = {'type': 'ingress', 'mode': 'dynamic', 'size': str(size),
              'xoff': str(xoff if xoff is not None else 0)}
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(BUFFER_POOL_TABLE, name, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@buffer_pool_add.command('egress')
@click.argument('name', metavar='<name>', required=True)
@click.argument('size', metavar='<size 0-67108864>', type=click.IntRange(0, BUFFER_SIZE_MAX))
@clicommon.pass_db
def buffer_pool_add_egress(db, name, size):
    """Add or update an egress buffer pool"""
    ctx = click.get_current_context()
    existing = db.cfgdb.get_entry(BUFFER_POOL_TABLE, name)
    _check_pool_add(db, name, 'egress', existing)
    _check_pool_size_total(db.cfgdb, name, 'egress', size)
    fields = {'type': 'egress', 'mode': 'dynamic', 'size': str(size)}
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(BUFFER_POOL_TABLE, name, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@pool.command('del')
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def buffer_pool_del(db, name):
    """Delete a buffer pool"""
    ctx = click.get_current_context()
    check_buffer_model(db.cfgdb)
    if not db.cfgdb.get_entry(BUFFER_POOL_TABLE, name):
        ctx.fail("Buffer pool '{}' not found".format(name))
    refs = get_pool_references(db.cfgdb, name)
    if refs:
        ctx.fail("Buffer pool '{}' referenced by {}, unapply first".format(name, ', '.join(sorted(refs))))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(BUFFER_POOL_TABLE, name, None)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@buffer.group()
def profile():
    """Configuration for buffer profiles"""
    pass


@profile.group('add')
def buffer_profile_add():
    """Add a buffer profile (ingress or egress)"""
    pass


@buffer_profile_add.group('ingress')
def buffer_profile_add_ingress():
    """Add an ingress buffer profile"""
    pass


@buffer_profile_add.group('egress')
def buffer_profile_add_egress():
    """Add an egress buffer profile"""
    pass


# pool direction must match; static/dynamic threshold mode is create-only
def _check_profile_add(db, name, pool, direction, mode):
    ctx = click.get_current_context()
    check_buffer_model(db.cfgdb)
    check_pool_exists(db.cfgdb, pool)
    pool_entry = db.cfgdb.get_entry(BUFFER_POOL_TABLE, pool) or {}
    pool_type = pool_entry.get('type')
    if pool_type != direction:
        ctx.fail("Pool '{}' is of type '{}'; use 'add {} {}' instead".format(
            pool, pool_type, pool_type, mode))
    existing = db.cfgdb.get_entry(BUFFER_PROFILE_TABLE, name)
    if existing and (('static_th' in existing) != (mode == 'static')):
        ctx.fail("Buffer profile threshold mode is create-only; delete and recreate it")


# reserved size must not exceed the referenced pool size
def _check_reserved_size_pool(cfg_db, pool, reserved_size):
    ctx = click.get_current_context()
    pool_entry = cfg_db.get_entry(BUFFER_POOL_TABLE, pool) or {}
    pool_size = int(pool_entry.get('size', 0))
    if int(reserved_size) > pool_size:
        ctx.fail("Reserved size {} exceeds the referenced pool '{}' size {}".format(reserved_size, pool, pool_size))


# existing profiles update in place: group fields cannot be added or removed
def _check_profile_freeze(ctx, name, existing, fields, group):
    if not existing:
        return
    for f in group:
        if f in fields and f not in existing:
            ctx.fail("Cannot add field '{}' to existing profile '{}'; delete and recreate it".format(f, name))
        if f not in fields and f in existing:
            ctx.fail("Field '{}' of profile '{}' must be provided on update (removal is not allowed)".format(f, name))


# static threshold (plus xoff for ingress) must not exceed the referenced pool size
def _check_static_threshold_pool(cfg_db, pool, threshold, xoff=None):
    ctx = click.get_current_context()
    pool_entry = cfg_db.get_entry(BUFFER_POOL_TABLE, pool) or {}
    pool_size = int(pool_entry.get('size', 0))
    total = int(threshold) + (int(xoff) if xoff is not None else 0)
    if total > pool_size:
        if xoff is None:
            ctx.fail("Static threshold {} exceeds the referenced pool '{}' size {}".format(
                threshold, pool, pool_size))
        else:
            ctx.fail("Sum of static threshold {} and xoff {} exceeds the referenced pool '{}' size {}".format(
                threshold, xoff, pool, pool_size))


# optional dynamic fields must not exceed the referenced pool size
def _check_dynamic_fields_pool(cfg_db, pool, xoff, xon, xon_offset):
    ctx = click.get_current_context()
    pool_entry = cfg_db.get_entry(BUFFER_POOL_TABLE, pool) or {}
    pool_size = int(pool_entry.get('size', 0))
    for f, v in (('xoff', xoff), ('xon', xon), ('xon_offset', xon_offset)):
        if v is not None and int(v) > pool_size:
            ctx.fail("{} {} exceeds the referenced pool '{}' size {}".format(f, v, pool, pool_size))


# xoff / xon optional; must be provided together as a pair
@buffer_profile_add_ingress.command('static')
@click.argument('name', metavar='<name>', required=True)
@click.argument('pool', metavar='<pool_name>', required=True)
@click.argument('reserved_size', metavar='<reserved_size 0-67108864>',
                type=click.IntRange(0, BUFFER_SIZE_MAX))
@click.argument('threshold', metavar='<threshold 0-67108864>',
                type=click.IntRange(0, BUFFER_SIZE_MAX))
@click.option('--xoff', type=click.IntRange(0, BUFFER_SIZE_MAX),
              help='xoff in bytes')
@click.option('--xon', type=click.IntRange(0, BUFFER_SIZE_MAX),
              help='xon in bytes')
@clicommon.pass_db
def buffer_profile_add_ingress_static(db, name, pool, reserved_size, threshold, xoff, xon):
    """Add or update an ingress static buffer profile"""
    ctx = click.get_current_context()
    _check_profile_add(db, name, pool, 'ingress', 'static')
    _check_reserved_size_pool(db.cfgdb, pool, reserved_size)
    if (xoff is None) != (xon is None):
        ctx.fail("xoff and xon must be configured together")
    _check_static_threshold_pool(db.cfgdb, pool, threshold, xoff)
    existing = db.cfgdb.get_entry(BUFFER_PROFILE_TABLE, name) or {}
    fields = {
        'pool': pool,
        'size': str(reserved_size),
        'static_th': str(threshold),
    }
    if xoff is not None:
        fields['xoff'] = str(xoff)
        fields['xon'] = str(xon)
    _check_profile_freeze(ctx, name, existing, fields, ('xoff', 'xon'))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(BUFFER_PROFILE_TABLE, name, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


# xoff optional; xon / xon-offset require xoff
@buffer_profile_add_ingress.command('dynamic')
@click.argument('name', metavar='<name>', required=True)
@click.argument('pool', metavar='<pool_name>', required=True)
@click.argument('reserved_size', metavar='<reserved_size 0-67108864>',
                type=click.IntRange(0, BUFFER_SIZE_MAX))
@click.argument('factor', metavar='<factor -7..3>',
                type=click.IntRange(DYNAMIC_TH_MIN, DYNAMIC_TH_MAX))
@click.option('--xoff', type=click.IntRange(0, BUFFER_SIZE_MAX),
              help='xoff in bytes')
@click.option('--xon', type=click.IntRange(0, BUFFER_SIZE_MAX),
              help='xon in bytes (default 0 when the group is created)')
@click.option('--xon-offset', type=click.IntRange(0, BUFFER_SIZE_MAX),
              help='xon offset in bytes (default 0 when the group is created)')
@clicommon.pass_db
def buffer_profile_add_ingress_dynamic(db, name, pool, reserved_size, factor, xoff, xon, xon_offset):
    """Add or update an ingress dynamic buffer profile"""
    ctx = click.get_current_context()
    _check_profile_add(db, name, pool, 'ingress', 'dynamic')
    _check_reserved_size_pool(db.cfgdb, pool, reserved_size)
    if (xon is not None or xon_offset is not None) and xoff is None:
        ctx.fail("xon / xon-offset require xoff to be configured")
    _check_dynamic_fields_pool(db.cfgdb, pool, xoff, xon, xon_offset)
    existing = db.cfgdb.get_entry(BUFFER_PROFILE_TABLE, name) or {}
    fields = {
        'pool': pool,
        'size': str(reserved_size),
        'dynamic_th': str(factor),
    }
    if xoff is not None:
        fields['xoff'] = str(xoff)
        # omitted xon / xon-offset default to 0 on create, keep original on update
        fields['xon'] = str(xon if xon is not None else existing.get('xon', 0))
        fields['xon_offset'] = str(xon_offset if xon_offset is not None else existing.get('xon_offset', 0))
    _check_profile_freeze(ctx, name, existing, fields, ('xoff', 'xon', 'xon_offset'))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(BUFFER_PROFILE_TABLE, name, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@buffer_profile_add_egress.command('static')
@click.argument('name', metavar='<name>', required=True)
@click.argument('pool', metavar='<pool_name>', required=True)
@click.argument('reserved_size', metavar='<reserved_size 0-67108864>',
                type=click.IntRange(0, BUFFER_SIZE_MAX))
@click.argument('threshold', metavar='<threshold 0-67108864>',
                type=click.IntRange(0, BUFFER_SIZE_MAX))
@clicommon.pass_db
def buffer_profile_add_egress_static(db, name, pool, reserved_size, threshold):
    """Add or update an egress static buffer profile"""
    ctx = click.get_current_context()
    _check_profile_add(db, name, pool, 'egress', 'static')
    _check_reserved_size_pool(db.cfgdb, pool, reserved_size)
    _check_static_threshold_pool(db.cfgdb, pool, threshold)
    fields = {
        'pool': pool,
        'size': str(reserved_size),
        'static_th': str(threshold),
    }
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(BUFFER_PROFILE_TABLE, name, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@buffer_profile_add_egress.command('dynamic')
@click.argument('name', metavar='<name>', required=True)
@click.argument('pool', metavar='<pool_name>', required=True)
@click.argument('reserved_size', metavar='<reserved_size 0-67108864>',
                type=click.IntRange(0, BUFFER_SIZE_MAX))
@click.argument('factor', metavar='<factor -7..3>',
                type=click.IntRange(DYNAMIC_TH_MIN, DYNAMIC_TH_MAX))
@clicommon.pass_db
def buffer_profile_add_egress_dynamic(db, name, pool, reserved_size, factor):
    """Add or update an egress dynamic buffer profile"""
    ctx = click.get_current_context()
    _check_profile_add(db, name, pool, 'egress', 'dynamic')
    _check_reserved_size_pool(db.cfgdb, pool, reserved_size)
    fields = {
        'pool': pool,
        'size': str(reserved_size),
        'dynamic_th': str(factor),
    }
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(BUFFER_PROFILE_TABLE, name, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@profile.command('del')
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def buffer_profile_del(db, name):
    """Delete a buffer profile"""
    ctx = click.get_current_context()
    check_buffer_model(db.cfgdb)
    if not db.cfgdb.get_entry(BUFFER_PROFILE_TABLE, name):
        ctx.fail("Buffer profile '{}' not found".format(name))
    refs = get_profile_references(db.cfgdb, name)
    if refs:
        ctx.fail("Buffer profile '{}' referenced by {}, unapply first".format(name, ', '.join(sorted(refs))))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(BUFFER_PROFILE_TABLE, name, None)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


def _bind_buffer_entry(db, cfg_db, table, interfaces, queue_list, profile):
    ctx = click.get_current_context()
    for i in interfaces:
        for q in queue_list:
            try:
                cfg_db.mod_entry(table, f'{i}|{q}', {'profile': profile})
            except ValueError as e:
                ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@buffer.group()
def queue():
    """Configuration for buffer queues"""
    pass


@queue.command('add')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('queue_list', metavar='<queue_list>', required=True)
@click.argument('profile', metavar='<profile>', required=True)
@clicommon.pass_db
def buffer_queue_add(db, interface_list, queue_list, profile):
    """Apply buffer profile to the specified queues"""
    ctx = click.get_current_context()
    check_buffer_model(db.cfgdb)
    check_profile_exists(db.cfgdb, profile)
    interfaces = split_interface_list(interface_list)
    check_interfaces_exist(db.cfgdb, interfaces)
    if not QUEUE_LIST_RE.fullmatch(queue_list):
        ctx.fail("Invalid queue_list '{}' — expected a comma-separated queue list "
                       "with no spaces, each item 'X' or 'X-Y' "
                       "(e.g. 1,3-5,7)".format(queue_list))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    _bind_buffer_entry(db, cfg_db, BUFFER_QUEUE_TABLE, interfaces, expand_queue_list(queue_list), profile)


@queue.command('del')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('queue_list', metavar='<queue_list>', required=True)
@clicommon.pass_db
def buffer_queue_del(db, interface_list, queue_list):
    """Remove buffer profile from the specified queues"""
    ctx = click.get_current_context()
    check_buffer_model(db.cfgdb)
    interfaces = split_interface_list(interface_list)
    check_interfaces_exist(db.cfgdb, interfaces)
    if not QUEUE_LIST_RE.fullmatch(queue_list):
        ctx.fail("Invalid queue_list '{}' — expected a comma-separated queue list "
                       "with no spaces, each item 'X' or 'X-Y' "
                       "(e.g. 1,3-5,7)".format(queue_list))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    for i in interfaces:
        for q in expand_queue_list(queue_list):
            _unbind_buffer_entry(db, cfg_db, BUFFER_QUEUE_TABLE, i, q)


@buffer.group()
def pg():
    """Configuration for buffer priority groups"""
    pass


@pg.command('add')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('pg_list', metavar='<pg_list>', required=True)
@click.argument('profile', metavar='<profile>', required=True)
@clicommon.pass_db
def buffer_pg_add(db, interface_list, pg_list, profile):
    """Apply buffer profile to the specified priority groups"""
    ctx = click.get_current_context()
    check_buffer_model(db.cfgdb)
    check_profile_exists(db.cfgdb, profile)
    interfaces = split_interface_list(interface_list)
    check_interfaces_exist(db.cfgdb, interfaces)
    if not PG_LIST_RE.fullmatch(pg_list):
        ctx.fail("Invalid pg_list '{}' — expected a comma-separated pg list "
                       "with no spaces, each item 'X' or 'X-Y' "
                       "(e.g. 1,3-5,7)".format(pg_list))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    _bind_buffer_entry(db, cfg_db, BUFFER_PG_TABLE, interfaces, expand_pg_list(pg_list), profile)


@pg.command('del')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('pg_list', metavar='<pg_list>', required=True)
@clicommon.pass_db
def buffer_pg_del(db, interface_list, pg_list):
    """Remove buffer profile from the specified priority groups"""
    ctx = click.get_current_context()
    check_buffer_model(db.cfgdb)
    interfaces = split_interface_list(interface_list)
    check_interfaces_exist(db.cfgdb, interfaces)
    if not PG_LIST_RE.fullmatch(pg_list):
        ctx.fail("Invalid pg_list '{}' — expected a comma-separated pg list "
                       "with no spaces, each item 'X' or 'X-Y' "
                       "(e.g. 1,3-5,7)".format(pg_list))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    for i in interfaces:
        for pg in expand_pg_list(pg_list):
            _unbind_buffer_entry(db, cfg_db, BUFFER_PG_TABLE, i, pg)


def register(cli):
    if 'qos' not in cli.commands:
        cli.add_command(qos)
    else:
        qos_node = cli.commands['qos']
        for sub_name, sub_cmd in qos.commands.items():
            existing = qos_node.commands.get(sub_name)
            if existing is None:
                qos_node.add_command(sub_cmd)
            elif hasattr(sub_cmd, 'commands') and hasattr(existing, 'commands'):
                for s2, c2 in sub_cmd.commands.items():
                    if s2 not in existing.commands:
                        existing.add_command(c2)
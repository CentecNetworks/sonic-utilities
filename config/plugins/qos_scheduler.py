#!/usr/bin/env python3

import re

import click

import utilities_common.cli as clicommon

from config.validated_config_db_connector import ValidatedConfigDBConnector

SCHEDULER_TABLE = 'SCHEDULER'
QUEUE_TABLE = 'QUEUE'
PORT_QOS_MAP_TABLE = 'PORT_QOS_MAP'
SCHEDULER_FIELD = 'scheduler'

SCHEDULER_NAME_RE = re.compile(r'^[a-zA-Z0-9][-a-zA-Z0-9_]{0,31}$')

# adv_sai rate upper bounds (bytes: 800Gbps/8)
MAX_RATE = {'bytes': 100000000000, 'packets': 1190476190}
# YANG uint32 cap for cbs/pbs
CBS_PBS_MAX = 4294967295

QUEUE_LIST_RE = re.compile(r'^\d+(-\d+)?(,\d+(-\d+)?)*$')
INTERFACE_LIST_RE = re.compile(r'\S+(,\S+)*')

SCHED_TYPE_CHOICES = ['dwrr', 'wrr', 'strict']

# CLI lowercase choices -> CONFIG_DB uppercase values
CLI_TO_REDISDB = {
    'dwrr': 'DWRR',
    'wrr': 'WRR',
    'strict': 'STRICT',
}


def validate_scheduler_name(name):
    ctx = click.get_current_context()
    if not SCHEDULER_NAME_RE.fullmatch(name):
        ctx.fail("Invalid scheduler name '{}' — must be 1-32 characters and start with a letter or digit; "
                       "only letters, digits, '-' and '_' allowed".format(name))


def validate_scheduler_fields(sched_type, pir, cir, weight, meter, cbs, pbs):
    ctx = click.get_current_context()
    # STRICT ignores weight: warn but still write it
    if sched_type == 'strict' and weight is not None:
        click.echo("Warning: --weight is invalid for strict", err=True)
    # default matrix: pir=MAX_RATE[meter], cir=0, cbs=cir, pbs=pir
    weight = 1 if weight is None else weight
    meter = 'bytes' if meter is None else meter
    pir = MAX_RATE[meter] if pir is None else pir
    cir = 0 if cir is None else cir
    cbs = cir if cbs is None else cbs
    pbs = pir if pbs is None else pbs
    # per-meter bound; IntRange cap is bytes-based so re-check here
    rate_max = MAX_RATE[meter]
    if not 0 <= pir <= rate_max:
        ctx.fail("PIR {} out of range [0, {}] ({})".format(pir, rate_max, meter))
    if not 0 <= cir <= rate_max:
        ctx.fail("CIR {} out of range [0, {}] ({})".format(cir, rate_max, meter))
    if pir < cir:
        ctx.fail("PIR must be >= CIR")
    if pbs < cbs:
        ctx.fail("PBS must be >= CBS")
    return {'type': CLI_TO_REDISDB[sched_type], 'weight': str(weight), 'meter_type': meter,
            'cir': str(cir), 'pir': str(pir), 'cbs': str(cbs), 'pbs': str(pbs)}


def check_scheduler_exists(cfg_db, name):
    ctx = click.get_current_context()
    if not cfg_db.get_entry(SCHEDULER_TABLE, name):
        ctx.fail("Scheduler '{}' not found; create it first".format(name))


# scan QUEUE + PORT_QOS_MAP scheduler refs (blocks profile deletion)
def get_scheduler_references(cfg_db, name):
    refs = []
    for key, entry in (cfg_db.get_table(QUEUE_TABLE) or {}).items():
        if isinstance(entry, dict) and entry.get(SCHEDULER_FIELD) == name:
            refs.append('QUEUE|' + (key if isinstance(key, str) else '|'.join(key)))
    for key, entry in (cfg_db.get_table(PORT_QOS_MAP_TABLE) or {}).items():
        if isinstance(entry, dict) and entry.get(SCHEDULER_FIELD) == name:
            refs.append('PORT_QOS_MAP|' + (key if isinstance(key, str) else '|'.join(key)))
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


# merge ids into consecutive [lo, hi] ranges
def _merge_queue_ranges(queue_list):
    out = []
    for q in sorted(set(queue_list)):
        if out and q == out[-1][1] + 1:
            out[-1][1] = q
        else:
            out.append([q, q])
    return out


# reverse-scan QUEUE keys (single/range/combo) for taken (port, queue) pairs
def _find_dup_scheduler_binding(db, interfaces, queue_list):
    taken = {}
    for raw_key, entry in (db.cfgdb.get_table(QUEUE_TABLE) or {}).items():
        # get_table returns tuple keys for multi-segment rows (e.g. QUEUE|p|q)
        key = '|'.join(raw_key) if isinstance(raw_key, tuple) else raw_key
        if not isinstance(entry, dict) or not entry.get(SCHEDULER_FIELD):
            continue
        if '|' not in key:
            continue
        port_part, idx_part = key.rsplit('|', 1)
        m = re.fullmatch(r'(\d+)(-(\d+))?', idx_part)
        if not m:
            continue
        lo = int(m.group(1))
        hi = int(m.group(3)) if m.group(3) else lo
        for p in split_interface_list(port_part):
            for q in range(lo, hi + 1):
                taken[(p, q)] = entry[SCHEDULER_FIELD]
    for i in interfaces:
        for q in queue_list:
            if (i, q) in taken:
                return i, q, taken[(i, q)]
    return None


# unbind single key first; else rewrite the covering range key minus this queue
def _unbind_queue_scheduler(db, cfg_db, interface, queue_id):
    ctx = click.get_current_context()
    queue_id = int(queue_id)
    single = f'{interface}|{queue_id}'
    entry = db.cfgdb.get_entry(QUEUE_TABLE, single) or {}
    if entry.get(SCHEDULER_FIELD):
        entry.pop(SCHEDULER_FIELD, None)
        try:
            cfg_db.set_entry(QUEUE_TABLE, single, entry)
        except ValueError as e:
            ctx.fail("Invalid ConfigDB. Error: {}".format(e))
        return
    for raw_key, sched_entry in (db.cfgdb.get_table(QUEUE_TABLE) or {}).items():
        # get_table returns tuple keys for multi-segment rows (e.g. QUEUE|p|q)
        key = '|'.join(raw_key) if isinstance(raw_key, tuple) else raw_key
        if not key.startswith(f'{interface}|'):
            continue
        idx = key[len(interface) + 1:]
        m = re.fullmatch(r'(\d+)-(\d+)', idx)
        if not m:
            continue
        lo, hi = int(m.group(1)), int(m.group(2))
        if not lo <= queue_id <= hi:
            continue
        sched = (sched_entry or {}).get(SCHEDULER_FIELD)
        remaining = [x for x in range(lo, hi + 1) if x != queue_id]
        try:
            cfg_db.set_entry(QUEUE_TABLE, key, None)
            for lo2, hi2 in _merge_queue_ranges(remaining):
                k = f'{interface}|{lo2}' if lo2 == hi2 else f'{interface}|{lo2}-{hi2}'
                fields = {SCHEDULER_FIELD: sched} if sched else None
                if fields:
                    cfg_db.set_entry(QUEUE_TABLE, k, fields)
        except ValueError as e:
            ctx.fail("Invalid ConfigDB. Error: {}".format(e))
        return


# plugin-local qos group: subgroups hang here; register merges them into the
# native qos group from config/main.py (or attaches this group if cli has none)
@click.group()
def qos():
    """QoS-related configuration tasks"""
    pass


@qos.group('scheduler')
def scheduler():
    """Configuration for scheduler profiles"""
    pass


@scheduler.command('add')
@click.argument('name', metavar='<name>', required=True)
@click.argument('sched_type', metavar='<sched_type>', type=click.Choice(SCHED_TYPE_CHOICES))
@click.option('--cir', type=click.IntRange(0, 100000000000),
              help='CIR rate, 0-100000000000 bytes / 0-1190476190 packets (default 0)')
@click.option('--pir', type=click.IntRange(0, 100000000000),
              help='PIR rate, 0-100000000000 bytes / 0-1190476190 packets (default = MAX_RATE)')
@click.option('--weight', type=click.IntRange(1, 100), help='weight, 1-100')
@click.option('--meter', type=click.Choice(['packets', 'bytes']), help='rate unit (default bytes)')
@click.option('--cbs', type=click.IntRange(0, 4294967295),
              help='CBS burst, 0-4294967295 (default = CIR)')
@click.option('--pbs', type=click.IntRange(0, 4294967295),
              help='PBS burst, 0-4294967295 (default = PIR)')
@clicommon.pass_db
def scheduler_add(db, name, sched_type, pir, cir, weight, meter, cbs, pbs):
    """Add or update a scheduler profile"""
    ctx = click.get_current_context()
    validate_scheduler_name(name)
    # full 7-field overwrite (upsert)
    fields = validate_scheduler_fields(sched_type, pir, cir, weight, meter, cbs, pbs)
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(SCHEDULER_TABLE, name, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


# referenced profiles cannot be deleted
@scheduler.command('del')
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def scheduler_del(db, name):
    """Delete a scheduler profile"""
    ctx = click.get_current_context()
    if not db.cfgdb.get_entry(SCHEDULER_TABLE, name):
        ctx.fail("Scheduler '{}' not found".format(name))
    refs = get_scheduler_references(db.cfgdb, name)
    if refs:
        ctx.fail("Scheduler '{}' referenced by {}, unapply first".format(name, ', '.join(sorted(refs))))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(SCHEDULER_TABLE, name, None)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@qos.group('queue')
def queue():
    """Configuration for QoS on queues"""
    pass


@queue.group('scheduler')
def queue_scheduler():
    """Apply or unapply scheduler on queues"""
    pass


@queue_scheduler.command('add')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('queue_list', metavar='<queue_list>', required=True)
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def queue_scheduler_add(db, interface_list, queue_list, name):
    """Apply scheduler to the specified queues"""
    ctx = click.get_current_context()
    interfaces = split_interface_list(interface_list)
    check_scheduler_exists(db.cfgdb, name)
    check_interfaces_exist(db.cfgdb, interfaces)
    if not QUEUE_LIST_RE.fullmatch(queue_list):
        ctx.fail("Invalid queue_list '{}' — expected a comma-separated queue list "
                       "with no spaces, each item 'X' or 'X-Y' "
                       "(e.g. 1,3-5,7)".format(queue_list))
    queue_ids = expand_queue_list(queue_list)
    # reject if any target (port, queue) is already bound
    dup = _find_dup_scheduler_binding(db, interfaces, queue_ids)
    if dup:
        ctx.fail("Queue '{}' queue '{}' already applied to '{}', unapply it first".format(
            dup[0], dup[1], dup[2]))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    for i in interfaces:
        for q in queue_ids:
            try:
                cfg_db.mod_entry(QUEUE_TABLE, f'{i}|{q}', {SCHEDULER_FIELD: name})
            except ValueError as e:
                ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@queue_scheduler.command('del')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('queue_list', metavar='<queue_list>', required=True)
@clicommon.pass_db
def queue_scheduler_del(db, interface_list, queue_list):
    """Unapply scheduler from the specified queues"""
    ctx = click.get_current_context()
    interfaces = split_interface_list(interface_list)
    check_interfaces_exist(db.cfgdb, interfaces)
    if not QUEUE_LIST_RE.fullmatch(queue_list):
        ctx.fail("Invalid queue_list '{}' — expected a comma-separated queue list "
                       "with no spaces, each item 'X' or 'X-Y' "
                       "(e.g. 1,3-5,7)".format(queue_list))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    for i in interfaces:
        for q in expand_queue_list(queue_list):
            _unbind_queue_scheduler(db, cfg_db, i, q)


@qos.group('interface')
def interface():
    """Configuration for QoS on interfaces"""
    pass


@interface.group('shape')
def interface_shape():
    """Configure shape on interfaces"""
    pass


@interface_shape.command('add')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('pir', metavar='<PIR rate, 0-100000000000 bytes / 0-1190476190 packets>',
                type=click.IntRange(0, 100000000000))
@click.option('--pbs', metavar='<PBS 0-4294967295>', type=click.IntRange(0, 4294967295))
@click.option('--meter', type=click.Choice(['bytes', 'packets']), default='bytes',
              help='rate unit (default bytes)')
@clicommon.pass_db
def interface_shape_add(db, interface_list, pir, pbs, meter):
    """Configure shape on the specified interfaces"""
    ctx = click.get_current_context()
    interfaces = split_interface_list(interface_list)
    check_interfaces_exist(db.cfgdb, interfaces)
    # per-meter bound (IntRange cap is bytes-based)
    rate_max = MAX_RATE[meter]
    if not 0 <= pir <= rate_max:
        ctx.fail("PIR {} out of range [0, {}] ({})".format(pir, rate_max, meter))
    # pbs defaults to pir
    pbs = pir if pbs is None else pbs
    if not 0 <= pbs <= CBS_PBS_MAX:
        ctx.fail("PBS {} out of range [0, {}]".format(pbs, CBS_PBS_MAX))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    for i in interfaces:
        entry = {'meter_type': meter, 'pir': str(pir)}
        # pir=0 (shape off) writes no pbs — YANG must requires pir > 0
        if pir > 0:
            entry['pbs'] = str(pbs)
        try:
            cfg_db.set_entry(SCHEDULER_TABLE, f'ifce_sch_{i}', entry)
            # bind PORT_QOS_MAP.scheduler to the internal shaper profile
            cfg_db.mod_entry(PORT_QOS_MAP_TABLE, i, {SCHEDULER_FIELD: f'ifce_sch_{i}'})
        except ValueError as e:
            ctx.fail("Invalid ConfigDB. Error: {}".format(e))


# clear PORT_QOS_MAP.scheduler, then drop the old profile when unreferenced
@interface_shape.command('del')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@clicommon.pass_db
def interface_shape_del(db, interface_list):
    """Remove shape from the specified interfaces"""
    ctx = click.get_current_context()
    interfaces = split_interface_list(interface_list)
    check_interfaces_exist(db.cfgdb, interfaces)
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    for i in interfaces:
        try:
            entry = db.cfgdb.get_entry(PORT_QOS_MAP_TABLE, i) or {}
            old = entry.pop(SCHEDULER_FIELD, None)
            if old is None:
                continue
            # hdel the field (an empty-string value is not treated as removal by orchagent)
            cfg_db.set_entry(PORT_QOS_MAP_TABLE, i, entry)
            if old:
                # exclude this port from the reference scan
                refs = [r for r in get_scheduler_references(db.cfgdb, old)
                        if r != f'PORT_QOS_MAP|{i}']
                if not refs:
                    cfg_db.set_entry(SCHEDULER_TABLE, old, None)
        except ValueError as e:
            ctx.fail("Invalid ConfigDB. Error: {}".format(e))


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

#!/usr/bin/env python3

import re

import click

import utilities_common.cli as clicommon

from config.validated_config_db_connector import ValidatedConfigDBConnector

WRED_PROFILE_TABLE = 'WRED_PROFILE'
QUEUE_TABLE = 'QUEUE'
WRED_PROFILE_FIELD = 'wred_profile'

WRED_NAME_RE = re.compile(r'^[a-zA-Z0-9][-a-zA-Z0-9_]{0,31}$')

# bounds: thresholds in bytes; caps copied from qos_buffer.py — update both files together
BUFFER_SIZE_MAX = 67108864
BUFFER_POOL_SIZE_TOTAL_MAX = 58812416
THRESHOLD_MAX = BUFFER_SIZE_MAX
PROB_MAX = 100

QUEUE_LIST_RE = re.compile(r'^\d+(-\d+)?(,\d+(-\d+)?)*$')
INTERFACE_LIST_RE = re.compile(r'\S+(,\S+)*')


def validate_wred_name(name):
    ctx = click.get_current_context()
    if not WRED_NAME_RE.fullmatch(name):
        ctx.fail("Invalid wred profile name '{}' — must be 1-32 characters and start with a letter or digit; "
                       "only letters, digits, '-' and '_' allowed".format(name))


# 3 color groups always written with enable=true; --yellow/--red default to green
def validate_wred_fields(green_min, green_max, green_prob, yellow, red, ecn):
    ctx = click.get_current_context()
    yellow = yellow or (green_min, green_max, green_prob)
    red = red or (green_min, green_max, green_prob)
    fields = {'ecn': ecn}
    for color, (min_th, max_th, prob) in (('green', (green_min, green_max, green_prob)),
                                          ('yellow', yellow),
                                          ('red', red)):
        if not 0 <= min_th <= THRESHOLD_MAX:
            ctx.fail("{} min threshold out of range [0, {}]".format(color.capitalize(), THRESHOLD_MAX))
        if not 0 <= max_th <= THRESHOLD_MAX:
            ctx.fail("{} max threshold out of range [0, {}]".format(color.capitalize(), THRESHOLD_MAX))
        for phase, th in (('min', min_th), ('max', max_th)):
            if th > BUFFER_POOL_SIZE_TOTAL_MAX:
                ctx.fail("{} {} threshold {} exceeds the platform limit {}".format(
                    color.capitalize(), phase, th, BUFFER_POOL_SIZE_TOTAL_MAX))
        if not 0 <= prob <= PROB_MAX:
            ctx.fail("{} drop probability out of range [0, {}]".format(color.capitalize(), PROB_MAX))
        if max_th < min_th:
            ctx.fail("{} max threshold must be >= min threshold".format(color.capitalize()))
        fields[f'wred_{color}_enable'] = 'true'
        fields[f'{color}_min_threshold'] = str(min_th)
        fields[f'{color}_max_threshold'] = str(max_th)
        fields[f'{color}_drop_probability'] = str(prob)
    return fields


def check_wred_exists(cfg_db, name):
    ctx = click.get_current_context()
    if not cfg_db.get_entry(WRED_PROFILE_TABLE, name):
        ctx.fail("Wred profile '{}' not found; create it first".format(name))


# reverse-scan QUEUE wred_profile refs (blocks deletion)
def get_wred_references(cfg_db, name):
    refs = []
    for key, entry in (cfg_db.get_table(QUEUE_TABLE) or {}).items():
        if isinstance(entry, dict) and entry.get(WRED_PROFILE_FIELD) == name:
            refs.append('QUEUE|' + (key if isinstance(key, str) else '|'.join(key)))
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


# find the covering range key (interface|lo-hi) for one queue
def _find_wred_range_entry(db, interface, queue_id):
    for raw_key, entry in (db.cfgdb.get_table(QUEUE_TABLE) or {}).items():
        # get_table returns tuple keys for multi-segment rows
        key = '|'.join(raw_key) if isinstance(raw_key, tuple) else raw_key
        if not key.startswith(f'{interface}|'):
            continue
        idx = key[len(interface) + 1:]
        m = re.fullmatch(r'(\d+)-(\d+)', idx)
        if not m:
            continue
        lo, hi = int(m.group(1)), int(m.group(2))
        if lo <= queue_id <= hi:
            return key, entry or {}
    return None, None


# single-key first; else rewrite the covering range key minus this queue
def _unbind_queue_wred(db, cfg_db, interface, queue_id):
    ctx = click.get_current_context()
    queue_id = int(queue_id)
    single = f'{interface}|{queue_id}'
    entry = db.cfgdb.get_entry(QUEUE_TABLE, single) or {}
    if entry.get(WRED_PROFILE_FIELD):
        entry.pop(WRED_PROFILE_FIELD, None)
        try:
            cfg_db.set_entry(QUEUE_TABLE, single, entry)
        except ValueError as e:
            ctx.fail("Invalid ConfigDB. Error: {}".format(e))
        return
    key, wred_entry = _find_wred_range_entry(db, interface, queue_id)
    if key is None:
        return
    wred_profile = wred_entry.get(WRED_PROFILE_FIELD)
    idx = key[len(interface) + 1:]
    # idx already fullmatched by _find_wred_range_entry
    m = re.fullmatch(r'(\d+)-(\d+)', idx)
    if m is None:
        ctx.fail("Invalid range key '{}'".format(key))
    lo, hi = int(m.group(1)), int(m.group(2))
    remaining = [x for x in range(lo, hi + 1) if x != queue_id]
    try:
        cfg_db.set_entry(QUEUE_TABLE, key, None)
        for lo2, hi2 in _merge_queue_ranges(remaining):
            k = f'{interface}|{lo2}' if lo2 == hi2 else f'{interface}|{lo2}-{hi2}'
            fields = {WRED_PROFILE_FIELD: wred_profile} if wred_profile else None
            if fields:
                cfg_db.set_entry(QUEUE_TABLE, k, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


# plugin-local qos group: subgroups hang here; register merges them into the
# native qos group from config/main.py (or attaches this group if cli has none)
@click.group()
def qos():
    """QoS-related configuration tasks"""
    pass


@qos.group('wred')
def wred():
    """Configuration for wred profiles"""
    pass


@wred.command('add')
@click.argument('name', metavar='<name>', required=True)
@click.argument('green_min', metavar='<green_min 0-67108864 bytes>', type=click.IntRange(0, 67108864))
@click.argument('green_max', metavar='<green_max 0-67108864 bytes>', type=click.IntRange(0, 67108864))
@click.argument('green_prob', metavar='<green_prob 0-100>', type=click.IntRange(0, 100))
@click.argument('ecn', metavar='<ecn_none|ecn_all>', type=click.Choice(['ecn_none', 'ecn_all']))
@click.option('--yellow', nargs=3, type=int, default=None,
              help='yellow group: <min> <max> <prob>; min/max 0-67108864 bytes, prob 0-100 (default: copy green group)')
@click.option('--red', nargs=3, type=int, default=None,
              help='red group: <min> <max> <prob>; min/max 0-67108864 bytes, prob 0-100 (default: copy green group)')
@clicommon.pass_db
def wred_add(db, name, green_min, green_max, green_prob, ecn, yellow, red):
    """Add or update a wred profile"""
    ctx = click.get_current_context()
    validate_wred_name(name)
    fields = validate_wred_fields(green_min, green_max, green_prob, yellow, red, ecn)
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(WRED_PROFILE_TABLE, name, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@wred.command('del')
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def wred_del(db, name):
    """Delete a wred profile"""
    ctx = click.get_current_context()
    if not db.cfgdb.get_entry(WRED_PROFILE_TABLE, name):
        ctx.fail("Wred profile '{}' not found".format(name))
    refs = get_wred_references(db.cfgdb, name)
    if refs:
        ctx.fail("Wred profile '{}' referenced by {}, unapply first".format(name, ', '.join(sorted(refs))))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(WRED_PROFILE_TABLE, name, None)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@qos.group('queue')
def queue():
    """Configuration for QoS on queues"""
    pass


@queue.group('wred')
def queue_wred():
    """Apply or unapply wred profile on queues"""
    pass


@queue_wred.command('add')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('queue_list', metavar='<queue_list>', required=True)
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def queue_wred_add(db, interface_list, queue_list, name):
    """Apply wred profile to the specified queues"""
    ctx = click.get_current_context()
    interfaces = split_interface_list(interface_list)
    check_wred_exists(db.cfgdb, name)
    check_interfaces_exist(db.cfgdb, interfaces)
    if not QUEUE_LIST_RE.fullmatch(queue_list):
        ctx.fail("Invalid queue_list '{}' — expected a comma-separated queue list "
                       "with no spaces, each item 'X' or 'X-Y' "
                       "(e.g. 1,3-5,7)".format(queue_list))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    for i in interfaces:
        for q in expand_queue_list(queue_list):
            try:
                cfg_db.mod_entry(QUEUE_TABLE, f'{i}|{q}', {WRED_PROFILE_FIELD: name})
            except ValueError as e:
                ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@queue_wred.command('del')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('queue_list', metavar='<queue_list>', required=True)
@clicommon.pass_db
def queue_wred_del(db, interface_list, queue_list):
    """Unapply wred profile from the specified queues"""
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
            _unbind_queue_wred(db, cfg_db, i, q)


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

#!/usr/bin/env python3

import re

import click
from tabulate import tabulate

import utilities_common.cli as clicommon

SCHEDULER_TABLE = 'SCHEDULER'
QUEUE_TABLE = 'QUEUE'
PORT_QOS_MAP_TABLE = 'PORT_QOS_MAP'
SCHEDULER_FIELD = 'scheduler'

# same bounds as config side; source of the pir display default
MAX_RATE = {'bytes': 100000000000, 'packets': 1190476190}
# display order
FIELD_ORDER = ['type', 'weight', 'meter_type', 'cir', 'pir', 'cbs', 'pbs']
# display defaults; cbs=cir and pbs=pir derived in _row_value
SCHEDULER_DEFAULTS = {'weight': '1', 'meter_type': 'bytes'}

QUEUE_LIST_RE = re.compile(r'^\d+(-\d+)?(,\d+(-\d+)?)*$')
INTERFACE_LIST_RE = re.compile(r'\S+(,\S+)*')


# validate then split; embedded spaces are rejected
def split_interface_list(interface_list):
    ctx = click.get_current_context()
    if not INTERFACE_LIST_RE.fullmatch(interface_list):
        ctx.fail("Invalid interface list '{}' — expected a comma-separated interface list "
                                         "with no spaces, each item an interface "
                                         "(e.g. Ethernet0,Ethernet1)".format(interface_list))
    return interface_list.split(',')


# pre-check interfaces: physical PORT only, PortChannel is rejected as a type error
def check_interfaces_exist(cfg_db, interfaces):
    ctx = click.get_current_context()
    for interface in interfaces:
        if cfg_db.get_entry('PORT', interface):
            continue
        if cfg_db.get_entry('PORTCHANNEL', interface):
            ctx.fail("Interface '{}' is not a physical port".format(interface))
        ctx.fail("Interface '{}' not found".format(interface))


def expand_queue_list(queue_list):
    queue_ids = []
    for part in queue_list.split(','):
        if '-' in part:
            lo, hi = (int(x) for x in part.split('-'))
            queue_ids.extend(range(lo, hi + 1))
        else:
            queue_ids.append(int(part))
    return queue_ids


@click.group()
def qos():
    """Show QoS related information"""
    pass


@qos.command('scheduler')
@click.argument('name', metavar='<name>', required=False)
@clicommon.pass_db
def show_scheduler(db, name):
    """Show scheduler profiles (all or a specific one)"""
    ctx = click.get_current_context()
    table = db.cfgdb.get_table(SCHEDULER_TABLE) or {}
    if name:
        if name not in table:
            ctx.fail("Scheduler '{}' not found".format(name))
        names = [name]
    else:
        # skip internal shape profiles (ifce_sch_*); view them via show qos interface shape
        names = sorted(n for n in table.keys() if not n.startswith('ifce_sch_'))
    for sched_name in names:
        entry = table.get(sched_name, {})
        # Skip weight for STRICT
        fields = FIELD_ORDER
        if entry.get('type') == 'STRICT':
            fields = [f for f in FIELD_ORDER if f != 'weight']
        rows = [(f, _row_value(entry, f)) for f in fields]
        click.echo("Scheduler: {}".format(sched_name))
        click.echo(tabulate(rows, headers=['Field', 'Value'], tablefmt="simple"))
        click.echo()


# display defaults: cir=0, cbs=cir, pbs=pir, pir=MAX_RATE[meter_type], type=STRICT
def _row_value(entry, field):
    if field in entry:
        return entry[field]
    if field == 'cir':
        return '0'
    if field == 'cbs':
        return _row_value(entry, 'cir')
    if field == 'pbs':
        return _row_value(entry, 'pir')
    if field == 'pir':
        return str(MAX_RATE[_row_value(entry, 'meter_type')])
    if field == 'type':
        return 'STRICT'
    return SCHEDULER_DEFAULTS.get(field, '')


@qos.group('queue')
def queue():
    """Show QoS configuration on queues"""
    pass


# reverse-lookup QUEUE table; single/range/combo keys all expanded
@queue.command('scheduler')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.option('--queue_list', metavar='<queue_list>',
              help='queue index filter: X / X-Y / comma-separated with no spaces (e.g. 1,3-5,7)')
@clicommon.pass_db
def show_queue_scheduler(db, interface_list, queue_list):
    """Show scheduler configuration on the specified queues"""
    ctx = click.get_current_context()
    queue_ids = None
    if queue_list is not None:
        if not QUEUE_LIST_RE.fullmatch(queue_list):
            ctx.fail("Invalid queue_list '{}' — expected a comma-separated queue list "
                                              "with no spaces, each item 'X' or 'X-Y' "
                                              "(e.g. 1,3-5,7)".format(queue_list))
        queue_ids = set(expand_queue_list(queue_list))
    qinterfaces = set(split_interface_list(interface_list))
    check_interfaces_exist(db.cfgdb, qinterfaces)
    rows, seen = [], set()
    for raw_key, entry in (db.cfgdb.get_table(QUEUE_TABLE) or {}).items():
        # get_table returns tuple keys for multi-segment rows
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
                if p in qinterfaces and (queue_ids is None or q in queue_ids) and (p, q) not in seen:
                    seen.add((p, q))
                    rows.append([p, str(q), entry[SCHEDULER_FIELD]])
    rows.sort(key=lambda r: (r[0], int(r[1])))
    click.echo(tabulate(rows, headers=['Interface', 'Queue', 'Scheduler'], tablefmt="simple"))


@qos.group('interface')
def interface():
    """Show QoS configuration on interfaces"""
    pass


# only ports bound to ifce_sch_<i>; internal profile name never shown
@interface.command('shape')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@clicommon.pass_db
def show_interface_shape(db, interface_list):
    """Show shape configuration on the specified interfaces"""
    interfaces = split_interface_list(interface_list)
    check_interfaces_exist(db.cfgdb, interfaces)
    rows = []
    for i in interfaces:
        entry = db.cfgdb.get_entry(SCHEDULER_TABLE, f'ifce_sch_{i}') or {}
        if entry:
            rows.append([i, _row_value(entry, 'meter_type'), _row_value(entry, 'pir'), _row_value(entry, 'pbs')])
    click.echo(tabulate(rows, headers=['Interface', 'Meter', 'PIR', 'PBS'], tablefmt="simple"))


def register(cli):
    # views/subgroups hang on the module-level qos group; merge into the cli qos group
    # shared subgroups (qos interface shared with map) merge sub-command-wise; never skip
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

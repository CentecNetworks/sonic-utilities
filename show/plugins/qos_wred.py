#!/usr/bin/env python3

import re

import click
from tabulate import tabulate

import utilities_common.cli as clicommon

WRED_PROFILE_TABLE = 'WRED_PROFILE'
QUEUE_TABLE = 'QUEUE'
WRED_PROFILE_FIELD = 'wred_profile'
# display order: ecn + per-color thresholds/probability (wred_*_enable hidden)
WRED_FIELD_ORDER = [
    'ecn',
    'green_min_threshold', 'green_max_threshold', 'green_drop_probability',
    'yellow_min_threshold', 'yellow_max_threshold', 'yellow_drop_probability',
    'red_min_threshold', 'red_max_threshold', 'red_drop_probability',
]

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


@qos.command('wred')
@click.argument('name', metavar='<name>', required=False)
@clicommon.pass_db
def show_wred(db, name):
    """Show wred profile entries (all or a specific one)"""
    ctx = click.get_current_context()
    table = db.cfgdb.get_table(WRED_PROFILE_TABLE) or {}
    if name:
        if name not in table:
            ctx.fail("Wred profile '{}' not found".format(name))
        names = [name]
    else:
        names = sorted(table.keys())
    for wred_name in names:
        entry = table.get(wred_name, {})
        click.echo("Wred Profile: {}".format(wred_name))
        rows = [[f, entry[f]] for f in WRED_FIELD_ORDER if f in entry]
        click.echo(tabulate(rows, headers=['Field', 'Value'], tablefmt="simple"))
        click.echo()


@qos.group('queue')
def queue():
    """Show QoS configuration on queues"""
    pass


# reverse-lookup QUEUE table; single/range/combo keys all expanded
@queue.command('wred')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.option('--queue_list', metavar='<queue_list>',
              help='queue index filter: X / X-Y / comma-separated with no spaces (e.g. 1,3-5,7)')
@clicommon.pass_db
def show_queue_wred(db, interface_list, queue_list):
    """Show wred profile configuration on the specified queues"""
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
        if not isinstance(entry, dict) or not entry.get(WRED_PROFILE_FIELD):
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
                    rows.append([p, str(q), entry[WRED_PROFILE_FIELD]])
    rows.sort(key=lambda r: (r[0], int(r[1])))
    click.echo(tabulate(rows, headers=['Interface', 'Queue', 'Wred Profile'], tablefmt="simple"))


def register(cli):
    # views/subgroups hang on the module-level qos group; merge into the cli qos group
    # shared subgroups (qos queue shared with show scheduler) merge sub-command-wise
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

#!/usr/bin/env python3

import re

import click
from tabulate import tabulate

import utilities_common.cli as clicommon

BUFFER_POOL_TABLE = 'BUFFER_POOL'
BUFFER_PROFILE_TABLE = 'BUFFER_PROFILE'
BUFFER_PG_TABLE = 'BUFFER_PG'
BUFFER_QUEUE_TABLE = 'BUFFER_QUEUE'

BUFFER_POOL_FIELD_ORDER = ['type', 'size', 'xoff']
BUFFER_PROFILE_FIELD_ORDER = ['pool', 'size', 'xon', 'xon_offset', 'xoff', 'static_th', 'dynamic_th']

QUEUE_LIST_RE = re.compile(r'^\d+(-\d+)?(,\d+(-\d+)?)*$')
PG_LIST_RE = re.compile(r'^\d+(-\d+)?(,\d+(-\d+)?)*$')
INTERFACE_LIST_RE = re.compile(r'\S+(,\S+)*')


# normalize tuple key, then split into port / idx
def _split_buffer_key(key):
    if isinstance(key, tuple):
        key = '|'.join(key)
    port, idx = key.rsplit('|', 1)
    return port, idx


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


def expand_pg_list(pg_list):
    pg_ids = []
    for part in pg_list.split(','):
        if '-' in part:
            lo, hi = (int(x) for x in part.split('-'))
            pg_ids.extend(range(lo, hi + 1))
        else:
            pg_ids.append(int(part))
    return pg_ids


@click.group()
def qos():
    """Show QoS related information"""
    pass


@qos.group('buffer')
def buffer():
    """Show QoS buffer configuration"""
    pass


@buffer.command('pool')
@click.argument('name', metavar='<name>', required=False)
@clicommon.pass_db
def show_buffer_pool(db, name):
    """Show buffer pool entries (all or a specific one)"""
    ctx = click.get_current_context()
    table = db.cfgdb.get_table(BUFFER_POOL_TABLE) or {}
    if name:
        if name not in table:
            ctx.fail("Pool '{}' not found".format(name))
        names = [name]
    else:
        names = sorted(table.keys())
    for pool_name in names:
        entry = table.get(pool_name, {})
        # Skip xoff for egress pools
        fields = BUFFER_POOL_FIELD_ORDER
        if entry.get('type') == 'egress':
            fields = [f for f in BUFFER_POOL_FIELD_ORDER if f != 'xoff']
        rows = [(f, entry[f]) for f in fields if f in entry]
        click.echo("Pool: {}".format(pool_name))
        click.echo(tabulate(rows, headers=['Field', 'Value'], tablefmt="simple"))
        click.echo()


@buffer.command('profile')
@click.argument('name', metavar='<name>', required=False)
@clicommon.pass_db
def show_buffer_profile(db, name):
    """Show buffer profile entries (all or a specific one)"""
    ctx = click.get_current_context()
    table = db.cfgdb.get_table(BUFFER_PROFILE_TABLE) or {}
    if name:
        if name not in table:
            ctx.fail("Profile '{}' not found".format(name))
        names = [name]
    else:
        names = sorted(table.keys())
    for profile_name in names:
        entry = table.get(profile_name, {})
        rows = [(f, entry[f]) for f in BUFFER_PROFILE_FIELD_ORDER if f in entry]
        click.echo("Profile: {}".format(profile_name))
        click.echo(tabulate(rows, headers=['Field', 'Value'], tablefmt="simple"))
        click.echo()


# reverse-lookup BUFFER_QUEUE table; single/range keys expanded
@buffer.command('queue')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.option('--queue_list', metavar='<queue_list>',
              help='queue filter: X / X-Y / comma-separated with no spaces (e.g. 1,3-5,7)')
@clicommon.pass_db
def show_buffer_queue(db, interface_list, queue_list):
    """Show buffer queue configuration on the specified queues"""
    ctx = click.get_current_context()
    queue_ids = None
    if queue_list is not None:
        if not QUEUE_LIST_RE.fullmatch(queue_list):
            ctx.fail("Invalid queue list '{}' — expected a comma-separated queue list "
                           "with no spaces, each item 'X' or 'X-Y' "
                           "(e.g. 1,3-5,7)".format(queue_list))
        queue_ids = set(expand_queue_list(queue_list))
    interfaces = set(split_interface_list(interface_list))
    check_interfaces_exist(db.cfgdb, interfaces)
    rows, seen = [], set()
    for key, entry in (db.cfgdb.get_table(BUFFER_QUEUE_TABLE) or {}).items():
        if not isinstance(entry, dict) or not entry.get('profile'):
            continue
        port_name, idx_part = _split_buffer_key(key)
        m = re.fullmatch(r'(\d+)(-(\d+))?', idx_part)
        if not m:
            continue
        lo = int(m.group(1))
        hi = int(m.group(3)) if m.group(3) else lo
        for p in split_interface_list(port_name):
            for q in range(lo, hi + 1):
                if p in interfaces and (queue_ids is None or q in queue_ids) and (p, q) not in seen:
                    seen.add((p, q))
                    rows.append([p, str(q), entry['profile']])
    rows.sort(key=lambda r: (r[0], int(r[1])))
    click.echo(tabulate(rows, headers=['Interface', 'Queue', 'Profile'], tablefmt="simple"))


# reverse-lookup BUFFER_PG table; single/range keys expanded
@buffer.command('pg')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.option('--pg_list', metavar='<pg_list>',
              help='pg filter: X / X-Y / comma-separated with no spaces (e.g. 1,3-5,7)')
@clicommon.pass_db
def show_buffer_pg(db, interface_list, pg_list):
    """Show buffer pg configuration on the specified priority groups"""
    ctx = click.get_current_context()
    pg_ids = None
    if pg_list is not None:
        if not PG_LIST_RE.fullmatch(pg_list):
            ctx.fail("Invalid pg_list '{}' — expected a comma-separated pg list "
                           "with no spaces, each item 'X' or 'X-Y' "
                           "(e.g. 1,3-5,7)".format(pg_list))
        pg_ids = set(expand_pg_list(pg_list))
    interfaces = set(split_interface_list(interface_list))
    check_interfaces_exist(db.cfgdb, interfaces)
    rows, seen = [], set()
    for key, entry in (db.cfgdb.get_table(BUFFER_PG_TABLE) or {}).items():
        if not isinstance(entry, dict) or not entry.get('profile'):
            continue
        port_name, idx_part = _split_buffer_key(key)
        m = re.fullmatch(r'(\d+)(-(\d+))?', idx_part)
        if not m:
            continue
        lo = int(m.group(1))
        hi = int(m.group(3)) if m.group(3) else lo
        for p in split_interface_list(port_name):
            for q in range(lo, hi + 1):
                if p in interfaces and (pg_ids is None or q in pg_ids) and (p, q) not in seen:
                    seen.add((p, q))
                    rows.append([p, str(q), entry['profile']])
    rows.sort(key=lambda r: (r[0], int(r[1])))
    click.echo(tabulate(rows, headers=['Interface', 'PG', 'Profile'], tablefmt="simple"))


def register(cli):
    # views/subgroups hang on the module-level qos group; merge into the cli qos group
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

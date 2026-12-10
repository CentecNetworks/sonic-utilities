#!/usr/bin/env python3

import re

import click
from tabulate import tabulate

import utilities_common.cli as clicommon

DSCP_TO_TC_TABLE = 'DSCP_TO_TC_MAP'
DOT1P_TO_TC_TABLE = 'DOT1P_TO_TC_MAP'
TC_TO_PG_TABLE = 'TC_TO_PRIORITY_GROUP_MAP'
TC_TO_QUEUE_TABLE = 'TC_TO_QUEUE_MAP'
TC_TO_DSCP_TABLE = 'TC_TO_DSCP_MAP'
TC_TO_DOT1P_TABLE = 'TC_TO_DOT1P_MAP'

PORT_QOS_MAP_TABLE = 'PORT_QOS_MAP'

PORT_QOS_MAP_FIELDS = [
    ('dscp_to_tc_map', 'dscp-to-tc-map'),
    ('dot1p_to_tc_map', 'dot1p-to-tc-map'),
    ('tc_to_pg_map', 'tc-to-pg-map'),
    ('tc_to_queue_map', 'tc-to-queue-map'),
    ('tc_to_dscp_map', 'tc-to-dscp-map'),
    ('tc_to_dot1p_map', 'tc-to-dot1p-map'),
]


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


@click.group()
def qos():
    """Show QoS related information"""
    pass


@qos.group('map')
def map():
    """Show QoS maps"""
    pass


def _show_map(db, name, table, in_header, out_header):
    ctx = click.get_current_context()
    table_data = db.cfgdb.get_table(table) or {}
    if name:
        if name not in table_data:
            ctx.fail("Map '{}' not found".format(name))
        names = [name]
    else:
        names = sorted(table_data.keys())
    for map_name in names:
        entries = table_data.get(map_name, {})
        rows = []
        for k, v in entries.items():
            try:
                rows.append([int(k), int(v)])
            except ValueError:
                # skip malformed entries (hand-written non-numeric rows)
                continue
        rows.sort()
        click.echo("Map: {}".format(map_name))
        click.echo(tabulate([[str(a), str(b)] for a, b in rows], headers=[in_header, out_header], tablefmt="simple"))
        click.echo()


@map.command('dscp-to-tc')
@click.argument('name', metavar='<name>', required=False)
@clicommon.pass_db
def show_dscp_to_tc(db, name):
    """Show dscp-to-tc-map entries (all or a specific one)"""
    _show_map(db, name, DSCP_TO_TC_TABLE, 'DSCP', 'TC')


@map.command('dot1p-to-tc')
@click.argument('name', metavar='<name>', required=False)
@clicommon.pass_db
def show_dot1p_to_tc(db, name):
    """Show dot1p-to-tc-map entries (all or a specific one)"""
    _show_map(db, name, DOT1P_TO_TC_TABLE, 'DOT1P', 'TC')


@map.command('tc-to-pg')
@click.argument('name', metavar='<name>', required=False)
@clicommon.pass_db
def show_tc_to_pg(db, name):
    """Show tc-to-priority-group-map entries (all or a specific one)"""
    _show_map(db, name, TC_TO_PG_TABLE, 'TC', 'PG')


@map.command('tc-to-queue')
@click.argument('name', metavar='<name>', required=False)
@clicommon.pass_db
def show_tc_to_queue(db, name):
    """Show tc-to-queue-map entries (all or a specific one)"""
    _show_map(db, name, TC_TO_QUEUE_TABLE, 'TC', 'QUEUE')


@map.command('tc-to-dscp')
@click.argument('name', metavar='<name>', required=False)
@clicommon.pass_db
def show_tc_to_dscp(db, name):
    """Show tc-to-dscp-map entries (all or a specific one)"""
    _show_map(db, name, TC_TO_DSCP_TABLE, 'TC', 'DSCP')


@map.command('tc-to-dot1p')
@click.argument('name', metavar='<name>', required=False)
@clicommon.pass_db
def show_tc_to_dot1p(db, name):
    """Show tc-to-dot1p-map entries (all or a specific one)"""
    _show_map(db, name, TC_TO_DOT1P_TABLE, 'TC', 'DOT1P')


@qos.group('interface')
def interface():
    """Show QoS configuration on interfaces"""
    pass


# show only configured map fields (missing ones omitted)
@interface.command('map')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@clicommon.pass_db
def show_interface_map(db, interface_list):
    """Show QoS map configuration on the specified interfaces"""
    interfaces = set(split_interface_list(interface_list))
    check_interfaces_exist(db.cfgdb, interfaces)
    rows = []
    for interface_name in sorted(interfaces):
        entry = db.cfgdb.get_entry(PORT_QOS_MAP_TABLE, interface_name) or {}
        for field, display in PORT_QOS_MAP_FIELDS:
            value = entry.get(field)
            if value:
                rows.append([interface_name, display, value])
    click.echo(tabulate(rows, headers=['Interface', 'Map Type', 'Map Name'], tablefmt="simple"))


def register(cli):
    # views/subgroups hang on the module-level qos group; merge into the cli qos group
    # shared subgroups (qos interface shared with scheduler) merge sub-command-wise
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

#!/usr/bin/env python3

import re

import click

import utilities_common.cli as clicommon

from config.validated_config_db_connector import ValidatedConfigDBConnector

DSCP_TO_TC_TABLE = 'DSCP_TO_TC_MAP'
DSCP_TO_TC_FIELD = 'dscp_to_tc_map'

DOT1P_TO_TC_TABLE = 'DOT1P_TO_TC_MAP'
DOT1P_TO_TC_FIELD = 'dot1p_to_tc_map'

TC_TO_PG_TABLE = 'TC_TO_PRIORITY_GROUP_MAP'
TC_TO_PG_FIELD = 'tc_to_pg_map'

TC_TO_QUEUE_TABLE = 'TC_TO_QUEUE_MAP'
TC_TO_QUEUE_FIELD = 'tc_to_queue_map'

TC_TO_DSCP_TABLE = 'TC_TO_DSCP_MAP'
TC_TO_DSCP_FIELD = 'tc_to_dscp_map'

TC_TO_DOT1P_TABLE = 'TC_TO_DOT1P_MAP'
TC_TO_DOT1P_FIELD = 'tc_to_dot1p_map'

PORT_QOS_MAP_TABLE = 'PORT_QOS_MAP'

MAP_NAME_RE = re.compile(r'^[a-zA-Z0-9][-a-zA-Z0-9_]{0,31}$')
INTERFACE_LIST_RE = re.compile(r'\S+(,\S+)*')

DSCP_MIN = 0
DSCP_MAX = 63
TC_MIN = 0
TC_MAX = 7
DOT1P_MIN = 0
DOT1P_MAX = 7
PG_MIN = 0
PG_MAX = 7
QUEUE_MIN = 0
QUEUE_MAX = 7

DEFAULT_DSCP_TO_TC = {str(d): str(d // 8) for d in range(64)}
DEFAULT_DOT1P_TO_TC = {str(d): str(d) for d in range(8)}
DEFAULT_TC_TO_PG = {str(t): str(t) for t in range(8)}
DEFAULT_TC_TO_QUEUE = {str(t): str(t) for t in range(8)}
DEFAULT_TC_TO_DSCP = {str(t): str(t * 8) for t in range(8)}
DEFAULT_TC_TO_DOT1P = {str(t): str(t) for t in range(8)}

# max number of maps for capped map types (tc-to-pg / tc-to-queue unlimited)
MAP_LIMITS = {
    DOT1P_TO_TC_TABLE: ('dot1p-to-tc', 7),
    DSCP_TO_TC_TABLE: ('dscp-to-tc', 15),
    TC_TO_DOT1P_TABLE: ('tc-to-dot1p', 7),
    TC_TO_DSCP_TABLE: ('tc-to-dscp', 15),
}


def validate_map_name(name):
    ctx = click.get_current_context()
    if not MAP_NAME_RE.fullmatch(name):
        ctx.fail("Invalid map name '{}' — must be 1-32 characters and start with a letter or digit; "
                       "only letters, digits, '-' and '_' allowed".format(name))


def parse_map_entries(entries, in_name, in_range, out_name, out_range):
    ctx = click.get_current_context()
    fields = {}
    for entry in entries:
        parts = entry.split(':')
        if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
            ctx.fail("Invalid entry '{}' — expected <{}>:<{}>, e.g. '{}:{}'".format(
                entry, in_name.lower(), out_name.lower(), in_range[0], out_range[0]))
        in_val = int(parts[0])
        out_val = int(parts[1])
        if not in_range[0] <= in_val <= in_range[1]:
            ctx.fail("{} {} out of range [{}, {}] in entry '{}'".format(
                in_name, in_val, in_range[0], in_range[1], entry))
        if not out_range[0] <= out_val <= out_range[1]:
            ctx.fail("{} {} out of range [{}, {}] in entry '{}'".format(
                out_name, out_val, out_range[0], out_range[1], entry))
        if in_val in fields:
            ctx.fail("Duplicate {} {} — conflicting entries '{}:{}', '{}:{}'".format(
                in_name, in_val, in_val, fields[in_val], in_val, out_val))
        fields[in_val] = out_val
    return fields


def check_map_exists(cfg_db, table, name):
    ctx = click.get_current_context()
    if not cfg_db.get_entry(table, name):
        ctx.fail("Map '{}' not found; create it first".format(name))


# count check for newly created maps (updating an existing map does not consume a slot)
def check_map_count(cfg_db, table, name):
    ctx = click.get_current_context()
    limit = MAP_LIMITS.get(table)
    if limit is None:
        return
    table_data = cfg_db.get_table(table) or {}
    if name in table_data:
        return
    if len(table_data) >= limit[1]:
        ctx.fail("Too many {} maps (max {})".format(limit[0], limit[1]))


# reverse-scan PORT_QOS_MAP bindings of a map (blocks deletion)
def get_map_references(cfg_db, field, name):
    refs = []
    port_qos_map_table = cfg_db.get_table(PORT_QOS_MAP_TABLE) or {}
    for key, entry in port_qos_map_table.items():
        if isinstance(entry, dict) and entry.get(field) == name:
            refs.append(key if isinstance(key, str) else '|'.join(key))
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


# one PORT_QOS_MAP field per interface; use_raw bypasses YANG (tc_to_dot1p_map has no model)
def _bind_map_field(db, interfaces, field, name, use_raw=False):
    ctx = click.get_current_context()
    cfg_db = db.cfgdb if use_raw else ValidatedConfigDBConnector(db.cfgdb)
    for i in interfaces:
        try:
            cfg_db.mod_entry(PORT_QOS_MAP_TABLE, i, {field: name})
        except ValueError as e:
            ctx.fail("Invalid ConfigDB. Error: {}".format(e))


# unbind = remove the field from the entry (hdel)
def _unbind_map_field(db, interfaces, field, use_raw=False):
    ctx = click.get_current_context()
    cfg_db = db.cfgdb if use_raw else ValidatedConfigDBConnector(db.cfgdb)
    for i in interfaces:
        entry = db.cfgdb.get_entry(PORT_QOS_MAP_TABLE, i)
        old = entry.get(field) if entry else None
        if not old:
            continue
        # remove the field from the entry (an empty-string value is not treated as removal by orchagent)
        entry.pop(field, None)
        try:
            cfg_db.set_entry(PORT_QOS_MAP_TABLE, i, entry)
        except ValueError as e:
            ctx.fail("Invalid ConfigDB. Error: {}".format(e))


# plugin-local qos group: subgroups hang here; register merges them into the
# native qos group from config/main.py (or attaches this group if cli has none)
@click.group()
def qos():
    """QoS-related configuration tasks"""
    pass


@qos.group('map')
def map():
    """Configuration for QoS maps"""
    pass


@map.group('dscp-to-tc')
def dscp_to_tc():
    """Configuration for dscp-to-tc-map"""
    pass


@dscp_to_tc.command('add')
@click.argument('name', metavar='<name>', required=True)
@click.argument('entries', metavar='[dscp:tc] [dscp:tc] ...', nargs=-1)
@clicommon.pass_db
def dscp_to_tc_add(db, name, entries):
    """Add or update a dscp-to-tc-map; unspecified entries default to tc = dscp / 8"""
    ctx = click.get_current_context()
    validate_map_name(name)
    check_map_count(db.cfgdb, DSCP_TO_TC_TABLE, name)
    # start from defaults; explicit entries override
    fields = dict(DEFAULT_DSCP_TO_TC)
    fields.update({str(k): str(v) for k, v in parse_map_entries(
        entries, 'DSCP', (DSCP_MIN, DSCP_MAX), 'TC', (TC_MIN, TC_MAX)).items()})
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(DSCP_TO_TC_TABLE, name, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@dscp_to_tc.command('del')
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def dscp_to_tc_del(db, name):
    """Delete a dscp-to-tc-map"""
    ctx = click.get_current_context()
    if not db.cfgdb.get_entry(DSCP_TO_TC_TABLE, name):
        ctx.fail("Map '{}' not found".format(name))
    refs = get_map_references(db.cfgdb, DSCP_TO_TC_FIELD, name)
    if refs:
        ctx.fail("Map '{}' referenced by {}, unapply first".format(name, ', '.join(sorted(refs))))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(DSCP_TO_TC_TABLE, name, None)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@map.group('dot1p-to-tc')
def dot1p_to_tc():
    """Configuration for dot1p-to-tc-map"""
    pass


@dot1p_to_tc.command('add')
@click.argument('name', metavar='<name>', required=True)
@click.argument('entries', metavar='[dot1p:tc] [dot1p:tc] ...', nargs=-1)
@clicommon.pass_db
def dot1p_to_tc_add(db, name, entries):
    """Add or update a dot1p-to-tc-map; unspecified entries default to tc = dot1p"""
    ctx = click.get_current_context()
    validate_map_name(name)
    check_map_count(db.cfgdb, DOT1P_TO_TC_TABLE, name)
    # start from defaults; explicit entries override
    fields = dict(DEFAULT_DOT1P_TO_TC)
    fields.update({str(k): str(v) for k, v in parse_map_entries(
        entries, 'DOT1P', (DOT1P_MIN, DOT1P_MAX), 'TC', (TC_MIN, TC_MAX)).items()})
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(DOT1P_TO_TC_TABLE, name, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@dot1p_to_tc.command('del')
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def dot1p_to_tc_del(db, name):
    """Delete a dot1p-to-tc-map"""
    ctx = click.get_current_context()
    if not db.cfgdb.get_entry(DOT1P_TO_TC_TABLE, name):
        ctx.fail("Map '{}' not found".format(name))
    refs = get_map_references(db.cfgdb, DOT1P_TO_TC_FIELD, name)
    if refs:
        ctx.fail("Map '{}' referenced by {}, unapply first".format(name, ', '.join(sorted(refs))))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(DOT1P_TO_TC_TABLE, name, None)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@map.group('tc-to-pg')
def tc_to_pg():
    """Configuration for tc-to-priority-group-map"""
    pass


@tc_to_pg.command('add')
@click.argument('name', metavar='<name>', required=True)
@click.argument('entries', metavar='[tc:pg] [tc:pg] ...', nargs=-1)
@clicommon.pass_db
def tc_to_pg_add(db, name, entries):
    """Add or update a tc-to-priority-group-map; unspecified entries default to pg = tc"""
    ctx = click.get_current_context()
    validate_map_name(name)
    check_map_count(db.cfgdb, TC_TO_PG_TABLE, name)
    # start from defaults; explicit entries override
    fields = dict(DEFAULT_TC_TO_PG)
    fields.update({str(k): str(v) for k, v in parse_map_entries(
        entries, 'TC', (TC_MIN, TC_MAX), 'PG', (PG_MIN, PG_MAX)).items()})
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(TC_TO_PG_TABLE, name, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@tc_to_pg.command('del')
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def tc_to_pg_del(db, name):
    """Delete a tc-to-priority-group-map"""
    ctx = click.get_current_context()
    if not db.cfgdb.get_entry(TC_TO_PG_TABLE, name):
        ctx.fail("Map '{}' not found".format(name))
    refs = get_map_references(db.cfgdb, TC_TO_PG_FIELD, name)
    if refs:
        ctx.fail("Map '{}' referenced by {}, unapply first".format(name, ', '.join(sorted(refs))))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(TC_TO_PG_TABLE, name, None)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@map.group('tc-to-queue')
def tc_to_queue():
    """Configuration for tc-to-queue-map"""
    pass


@tc_to_queue.command('add')
@click.argument('name', metavar='<name>', required=True)
@click.argument('entries', metavar='[tc:queue] [tc:queue] ...', nargs=-1)
@clicommon.pass_db
def tc_to_queue_add(db, name, entries):
    """Add or update a tc-to-queue-map; unspecified entries default to queue = tc"""
    ctx = click.get_current_context()
    validate_map_name(name)
    check_map_count(db.cfgdb, TC_TO_QUEUE_TABLE, name)
    # start from defaults; explicit entries override
    fields = dict(DEFAULT_TC_TO_QUEUE)
    fields.update({str(k): str(v) for k, v in parse_map_entries(
        entries, 'TC', (TC_MIN, TC_MAX), 'QUEUE', (QUEUE_MIN, QUEUE_MAX)).items()})
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(TC_TO_QUEUE_TABLE, name, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@tc_to_queue.command('del')
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def tc_to_queue_del(db, name):
    """Delete a tc-to-queue-map"""
    ctx = click.get_current_context()
    if not db.cfgdb.get_entry(TC_TO_QUEUE_TABLE, name):
        ctx.fail("Map '{}' not found".format(name))
    refs = get_map_references(db.cfgdb, TC_TO_QUEUE_FIELD, name)
    if refs:
        ctx.fail("Map '{}' referenced by {}, unapply first".format(name, ', '.join(sorted(refs))))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(TC_TO_QUEUE_TABLE, name, None)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@map.group('tc-to-dscp')
def tc_to_dscp():
    """Configuration for tc-to-dscp-map"""
    pass


@tc_to_dscp.command('add')
@click.argument('name', metavar='<name>', required=True)
@click.argument('entries', metavar='[tc:dscp] [tc:dscp] ...', nargs=-1)
@clicommon.pass_db
def tc_to_dscp_add(db, name, entries):
    """Add or update a tc-to-dscp-map; unspecified entries default to dscp = tc * 8"""
    ctx = click.get_current_context()
    validate_map_name(name)
    check_map_count(db.cfgdb, TC_TO_DSCP_TABLE, name)
    # start from defaults; explicit entries override
    fields = dict(DEFAULT_TC_TO_DSCP)
    fields.update({str(k): str(v) for k, v in parse_map_entries(
        entries, 'TC', (TC_MIN, TC_MAX), 'DSCP', (DSCP_MIN, DSCP_MAX)).items()})
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(TC_TO_DSCP_TABLE, name, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@tc_to_dscp.command('del')
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def tc_to_dscp_del(db, name):
    """Delete a tc-to-dscp-map"""
    ctx = click.get_current_context()
    if not db.cfgdb.get_entry(TC_TO_DSCP_TABLE, name):
        ctx.fail("Map '{}' not found".format(name))
    refs = get_map_references(db.cfgdb, TC_TO_DSCP_FIELD, name)
    if refs:
        ctx.fail("Map '{}' referenced by {}, unapply first".format(name, ', '.join(sorted(refs))))
    cfg_db = ValidatedConfigDBConnector(db.cfgdb)
    try:
        cfg_db.set_entry(TC_TO_DSCP_TABLE, name, None)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@map.group('tc-to-dot1p')
def tc_to_dot1p():
    """Configuration for tc-to-dot1p-map"""
    pass


@tc_to_dot1p.command('add')
@click.argument('name', metavar='<name>', required=True)
@click.argument('entries', metavar='[tc:dot1p] [tc:dot1p] ...', nargs=-1)
@clicommon.pass_db
def tc_to_dot1p_add(db, name, entries):
    """Add or update a tc-to-dot1p-map; unspecified entries default to dot1p = tc"""
    ctx = click.get_current_context()
    validate_map_name(name)
    check_map_count(db.cfgdb, TC_TO_DOT1P_TABLE, name)
    # start from defaults; explicit entries override
    fields = dict(DEFAULT_TC_TO_DOT1P)
    fields.update({str(k): str(v) for k, v in parse_map_entries(
        entries, 'TC', (TC_MIN, TC_MAX), 'DOT1P', (DOT1P_MIN, DOT1P_MAX)).items()})
    try:
        # no YANG model: write via raw connector; CLI-side validation is the safety net
        db.cfgdb.set_entry(TC_TO_DOT1P_TABLE, name, fields)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@tc_to_dot1p.command('del')
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def tc_to_dot1p_del(db, name):
    """Delete a tc-to-dot1p-map"""
    ctx = click.get_current_context()
    if not db.cfgdb.get_entry(TC_TO_DOT1P_TABLE, name):
        ctx.fail("Map '{}' not found".format(name))
    refs = get_map_references(db.cfgdb, TC_TO_DOT1P_FIELD, name)
    if refs:
        ctx.fail("Map '{}' referenced by {}, unapply first".format(name, ', '.join(sorted(refs))))
    try:
        # no YANG model: write via raw connector
        db.cfgdb.set_entry(TC_TO_DOT1P_TABLE, name, None)
    except ValueError as e:
        ctx.fail("Invalid ConfigDB. Error: {}".format(e))


@qos.group('interface')
def interface():
    """Configuration for QoS on interfaces"""
    pass


@interface.group('dscp-to-tc-map')
def interface_dscp_to_tc_map():
    """Apply or unapply dscp-to-tc-map on interfaces"""
    pass


@interface_dscp_to_tc_map.command('add')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def interface_dscp_to_tc_add(db, interface_list, name):
    """Apply dscp-to-tc-map to the specified interfaces"""
    interfaces = split_interface_list(interface_list)
    check_map_exists(db.cfgdb, DSCP_TO_TC_TABLE, name)
    check_interfaces_exist(db.cfgdb, interfaces)
    _bind_map_field(db, interfaces, DSCP_TO_TC_FIELD, name)


@interface_dscp_to_tc_map.command('del')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@clicommon.pass_db
def interface_dscp_to_tc_del(db, interface_list):
    """Unapply dscp-to-tc-map from the specified interfaces"""
    interfaces = split_interface_list(interface_list)
    check_interfaces_exist(db.cfgdb, interfaces)
    _unbind_map_field(db, interfaces, DSCP_TO_TC_FIELD)


@interface.group('dot1p-to-tc-map')
def interface_dot1p_to_tc_map():
    """Apply or unapply dot1p-to-tc-map on interfaces"""
    pass


@interface_dot1p_to_tc_map.command('add')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def interface_dot1p_to_tc_add(db, interface_list, name):
    """Apply dot1p-to-tc-map to the specified interfaces"""
    interfaces = split_interface_list(interface_list)
    check_map_exists(db.cfgdb, DOT1P_TO_TC_TABLE, name)
    check_interfaces_exist(db.cfgdb, interfaces)
    _bind_map_field(db, interfaces, DOT1P_TO_TC_FIELD, name)


@interface_dot1p_to_tc_map.command('del')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@clicommon.pass_db
def interface_dot1p_to_tc_del(db, interface_list):
    """Unapply dot1p-to-tc-map from the specified interfaces"""
    interfaces = split_interface_list(interface_list)
    check_interfaces_exist(db.cfgdb, interfaces)
    _unbind_map_field(db, interfaces, DOT1P_TO_TC_FIELD)


@interface.group('tc-to-pg-map')
def interface_tc_to_pg_map():
    """Apply or unapply tc-to-priority-group-map on interfaces"""
    pass


@interface_tc_to_pg_map.command('add')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def interface_tc_to_pg_add(db, interface_list, name):
    """Apply tc-to-priority-group-map to the specified interfaces"""
    interfaces = split_interface_list(interface_list)
    check_map_exists(db.cfgdb, TC_TO_PG_TABLE, name)
    check_interfaces_exist(db.cfgdb, interfaces)
    _bind_map_field(db, interfaces, TC_TO_PG_FIELD, name)


@interface_tc_to_pg_map.command('del')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@clicommon.pass_db
def interface_tc_to_pg_del(db, interface_list):
    """Unapply tc-to-priority-group-map from the specified interfaces"""
    interfaces = split_interface_list(interface_list)
    check_interfaces_exist(db.cfgdb, interfaces)
    _unbind_map_field(db, interfaces, TC_TO_PG_FIELD)


@interface.group('tc-to-queue-map')
def interface_tc_to_queue_map():
    """Apply or unapply tc-to-queue-map on interfaces"""
    pass


@interface_tc_to_queue_map.command('add')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def interface_tc_to_queue_add(db, interface_list, name):
    """Apply tc-to-queue-map to the specified interfaces"""
    interfaces = split_interface_list(interface_list)
    check_map_exists(db.cfgdb, TC_TO_QUEUE_TABLE, name)
    check_interfaces_exist(db.cfgdb, interfaces)
    _bind_map_field(db, interfaces, TC_TO_QUEUE_FIELD, name)


@interface_tc_to_queue_map.command('del')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@clicommon.pass_db
def interface_tc_to_queue_del(db, interface_list):
    """Unapply tc-to-queue-map from the specified interfaces"""
    interfaces = split_interface_list(interface_list)
    check_interfaces_exist(db.cfgdb, interfaces)
    _unbind_map_field(db, interfaces, TC_TO_QUEUE_FIELD)


@interface.group('tc-to-dscp-map')
def interface_tc_to_dscp_map():
    """Apply or unapply tc-to-dscp-map on interfaces"""
    pass


@interface_tc_to_dscp_map.command('add')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def interface_tc_to_dscp_add(db, interface_list, name):
    """Apply tc-to-dscp-map to the specified interfaces"""
    interfaces = split_interface_list(interface_list)
    check_map_exists(db.cfgdb, TC_TO_DSCP_TABLE, name)
    check_interfaces_exist(db.cfgdb, interfaces)
    _bind_map_field(db, interfaces, TC_TO_DSCP_FIELD, name)


@interface_tc_to_dscp_map.command('del')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@clicommon.pass_db
def interface_tc_to_dscp_del(db, interface_list):
    """Unapply tc-to-dscp-map from the specified interfaces"""
    interfaces = split_interface_list(interface_list)
    check_interfaces_exist(db.cfgdb, interfaces)
    _unbind_map_field(db, interfaces, TC_TO_DSCP_FIELD)


@interface.group('tc-to-dot1p-map')
def interface_tc_to_dot1p_map():
    """Apply or unapply tc-to-dot1p-map on interfaces"""
    pass


@interface_tc_to_dot1p_map.command('add')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@click.argument('name', metavar='<name>', required=True)
@clicommon.pass_db
def interface_tc_to_dot1p_add(db, interface_list, name):
    """Apply tc-to-dot1p-map to the specified interfaces"""
    interfaces = split_interface_list(interface_list)
    check_map_exists(db.cfgdb, TC_TO_DOT1P_TABLE, name)
    check_interfaces_exist(db.cfgdb, interfaces)
    # tc_to_dot1p_map has no YANG model: bind with use_raw=True
    _bind_map_field(db, interfaces, TC_TO_DOT1P_FIELD, name, use_raw=True)


@interface_tc_to_dot1p_map.command('del')
@click.argument('interface_list', metavar='<interface_list>', required=True)
@clicommon.pass_db
def interface_tc_to_dot1p_del(db, interface_list):
    """Unapply tc-to-dot1p-map from the specified interfaces"""
    interfaces = split_interface_list(interface_list)
    check_interfaces_exist(db.cfgdb, interfaces)
    _unbind_map_field(db, interfaces, TC_TO_DOT1P_FIELD, use_raw=True)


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

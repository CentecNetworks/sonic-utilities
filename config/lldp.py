"""``config lldp ...`` commands.

Validates input and writes CONFIG_DB only.  lldpmgrd converts the persisted
configuration to lldpcli commands, both on startup and on every change.
"""

import click

import utilities_common.cli as clicommon
from sonic_py_common.interface import inband_prefix, recirc_prefix, backplane_prefix


LLDP_TABLE = "LLDP"
LLDP_GLOBAL_KEY = "GLOBAL"
LLDP_PORT_TABLE = "LLDP_PORT"
PORT_TABLE = "PORT"

HELLO_TIME_MIN = 5
HELLO_TIME_MAX = 254
MULTIPLIER_MIN = 1
MULTIPLIER_MAX = 10

VALID_MODES = ("RECEIVE", "TRANSMIT")
VALID_STATUS = ("rx-and-tx", "rx-only", "tx-only", "disabled")

STATUS_TO_MODE = {
    "rx-only": "RECEIVE",
    "tx-only": "TRANSMIT",
    "rx-and-tx": None,
    "disabled": None,
}


class LldpError(Exception):
    """Raised when validation or the CONFIG_DB write fails."""


def _as_bool(value):
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes", "on")


def validate_int_range(name, value, low, high):
    """Return value as a string after checking the inclusive YANG range."""
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise LldpError(
            "{} must be an integer between {} and {}".format(name, low, high)
        )
    if number < low or number > high:
        raise LldpError("{} must be between {} and {}".format(name, low, high))
    return str(number)


def validate_mode(mode):
    if mode not in VALID_MODES:
        raise LldpError("mode must be one of {}".format(", ".join(VALID_MODES)))
    return mode


def validate_status(status):
    if status not in VALID_STATUS:
        raise LldpError("status must be one of {}".format(", ".join(VALID_STATUS)))
    return status


def validate_text(name, text):
    if text is None or not str(text).strip():
        raise LldpError("{} must not be empty".format(name))
    return str(text)


def validate_interface(cfgdb, ifname):
    """Reject special interfaces and interfaces absent from CONFIG_DB PORT."""
    if not ifname:
        raise LldpError("interface name must not be empty")
    prefixes = (inband_prefix(), recirc_prefix(), backplane_prefix())
    if any(ifname.startswith(prefix) for prefix in prefixes):
        raise LldpError("LLDP is not managed on interface {}".format(ifname))
    if not cfgdb.get_entry(PORT_TABLE, ifname):
        raise LldpError("interface {} does not exist".format(ifname))
    return ifname


def config_from_status(entry, status):
    """Return enabled/mode for status; other fields kept, 'disabled' keeps mode."""
    status = validate_status(status)
    new = dict(entry or {})
    if status == "disabled":
        new["enabled"] = "false"
        return new
    new["enabled"] = "true"
    if status == "rx-and-tx":
        new.pop("mode", None)
    else:
        new["mode"] = STATUS_TO_MODE[status]
    return new


def read_global(cfgdb):
    return dict(cfgdb.get_entry(LLDP_TABLE, LLDP_GLOBAL_KEY) or {})


def read_port(cfgdb, ifname):
    return dict(cfgdb.get_entry(LLDP_PORT_TABLE, ifname) or {})


def write_entry(cfgdb, table, key, old, new):
    """Diff-write fields; a ``None`` value deletes the field in CONFIG_DB."""
    if not new:
        if old:
            cfgdb.mod_entry(table, key, None)
        return
    updates = {}
    for field, value in new.items():
        if old.get(field) != value:
            updates[field] = value
    for field in old:
        if field not in new:
            updates[field] = None
    if updates:
        cfgdb.mod_entry(table, key, updates)


def commit_entry(cfgdb, table, key, old, new):
    """Write a CONFIG_DB diff, surfacing failures as LldpError."""
    try:
        write_entry(cfgdb, table, key, old, new)
    except Exception as error:
        raise LldpError("CONFIG_DB write failed: {}".format(error))


def set_global_field(cfgdb, field, value, delete=False):
    """Set or delete a scalar GLOBAL field (hello_time, multiplier, text)."""
    if field not in ("hello_time", "multiplier", "system_name", "system_description"):
        raise LldpError("unsupported global field {}".format(field))
    if not delete:
        if field == "hello_time":
            value = validate_int_range("hello_time", value, HELLO_TIME_MIN, HELLO_TIME_MAX)
        elif field == "multiplier":
            value = validate_int_range("multiplier", value, MULTIPLIER_MIN, MULTIPLIER_MAX)
        elif field in ("system_name", "system_description"):
            value = validate_text(field, value)
    old = read_global(cfgdb)
    new = dict(old)
    if delete:
        new.pop(field, None)
    else:
        new[field] = str(value)
    commit_entry(cfgdb, LLDP_TABLE, LLDP_GLOBAL_KEY, old, new)


def set_global_bool_field(cfgdb, field, value=True, delete=False):
    """Set/delete a boolean TLV-suppression field."""
    if field not in ("supp_mgmt_address_tlv", "supp_system_capabilities_tlv"):
        raise LldpError("unsupported boolean global field {}".format(field))
    old = read_global(cfgdb)
    new = dict(old)
    if delete:
        new.pop(field, None)
    else:
        new[field] = "true" if _as_bool(value) else "false"
    commit_entry(cfgdb, LLDP_TABLE, LLDP_GLOBAL_KEY, old, new)


def set_global_enabled(cfgdb, enabled):
    """Enable or disable LLDP while preserving the configured mode."""
    old = read_global(cfgdb)
    new = dict(old)
    new["enabled"] = "true" if enabled else "false"
    commit_entry(cfgdb, LLDP_TABLE, LLDP_GLOBAL_KEY, old, new)


def set_global_status(cfgdb, status):
    """Set the global enabled/mode pair from an lldpcli status keyword."""
    old = read_global(cfgdb)
    new = config_from_status(old, status)
    commit_entry(cfgdb, LLDP_TABLE, LLDP_GLOBAL_KEY, old, new)


def set_port_status(cfgdb, ifname, status=None, delete=False):
    """Set or delete LLDP_PORT|<ifname> (enabled/mode)."""
    validate_interface(cfgdb, ifname)
    old = read_port(cfgdb, ifname)
    new = {} if delete else config_from_status(old, status)
    if old == new:
        return
    commit_entry(cfgdb, LLDP_PORT_TABLE, ifname, old, new)


def set_port_enabled(cfgdb, ifname, enabled):
    """Enable/disable LLDP on an interface while preserving the configured mode."""
    validate_interface(cfgdb, ifname)
    old = read_port(cfgdb, ifname)
    new = dict(old)
    new["enabled"] = "true" if enabled else "false"
    if old == new:
        return
    commit_entry(cfgdb, LLDP_PORT_TABLE, ifname, old, new)


##############################################################################
# Click command tree
##############################################################################


def _lldp_apply(db, func, *args, **kwargs):
    try:
        func(db.cfgdb, *args, **kwargs)
    except LldpError as error:
        click.echo("Error: {}".format(error), err=True)
        raise click.Abort()


@click.group(cls=clicommon.AliasedGroup, name='lldp')
def lldp():
    """LLDP configuration"""
    pass


@lldp.command(name='enable')
@clicommon.pass_db
def lldp_enable(db):
    """Enable LLDP"""
    _lldp_apply(db, set_global_enabled, True)


@lldp.command(name='disable')
@clicommon.pass_db
def lldp_disable(db):
    """Disable LLDP"""
    _lldp_apply(db, set_global_enabled, False)


@lldp.command(name='mode')
@click.argument('status', metavar='<rx-and-tx|rx-only|tx-only>',
                type=click.Choice(['rx-and-tx', 'rx-only', 'tx-only']))
@clicommon.pass_db
def lldp_mode(db, status):
    """Set the global LLDP receive/transmit mode"""
    _lldp_apply(db, set_global_status, status)


@lldp.command(name='hello-time')
@click.argument('value', metavar='<5-254>')
@clicommon.pass_db
def lldp_hello_time(db, value):
    """Set hello timer (tx-interval) in seconds (default 30)"""
    _lldp_apply(db, set_global_field, 'hello_time', value)


@lldp.command(name='multiplier')
@click.argument('value', metavar='<1-10>')
@clicommon.pass_db
def lldp_multiplier(db, value):
    """Set hold-time multiplier (tx-hold) (default 4)"""
    _lldp_apply(db, set_global_field, 'multiplier', value)


@lldp.command(name='system-name')
@click.argument('text', metavar='<TEXT|default>')
@clicommon.pass_db
def lldp_system_name(db, text):
    """Set system name (hostname TLV)"""
    if text.lower() == 'default':
        _lldp_apply(db, set_global_field, 'system_name', None, delete=True)
    else:
        _lldp_apply(db, set_global_field, 'system_name', text)


@lldp.command(name='system-description')
@click.argument('text', metavar='<TEXT|default>')
@clicommon.pass_db
def lldp_system_description(db, text):
    """Set system description"""
    if text.lower() == 'default':
        _lldp_apply(db, set_global_field, 'system_description', None, delete=True)
    else:
        _lldp_apply(db, set_global_field, 'system_description', text)


@lldp.group(name='suppress-tlv', cls=clicommon.AliasedGroup)
def lldp_suppress_tlv():
    """Stop advertising optional TLVs"""
    pass


def _lldp_suppress_tlv(db, field, action):
    if action == 'default':
        _lldp_apply(db, set_global_bool_field, field, False, delete=True)
    else:
        _lldp_apply(db, set_global_bool_field, field, action == 'enable')


@lldp_suppress_tlv.command(name='mgmt-address')
@click.argument('action', metavar='<enable|disable|default>',
                type=click.Choice(['enable', 'disable', 'default']))
@clicommon.pass_db
def lldp_suppress_mgmt_address(db, action):
    """Management Address TLV"""
    _lldp_suppress_tlv(db, 'supp_mgmt_address_tlv', action)


@lldp_suppress_tlv.command(name='system-capabilities')
@click.argument('action', metavar='<enable|disable|default>',
                type=click.Choice(['enable', 'disable', 'default']))
@clicommon.pass_db
def lldp_suppress_system_capabilities(db, action):
    """System Capabilities TLV"""
    _lldp_suppress_tlv(db, 'supp_system_capabilities_tlv', action)


@lldp.group(name='interface', cls=clicommon.AliasedGroup)
@click.argument('ifname', metavar='<interface_name>')
def lldp_interface(ifname):
    """Override LLDP settings per interface_name"""
    pass


@lldp_interface.command(name='enable')
@clicommon.pass_db
@click.pass_context
def lldp_interface_enable(ctx, db):
    """Enable LLDP"""
    _lldp_apply(db, set_port_enabled, ctx.parent.params['ifname'], True)


@lldp_interface.command(name='disable')
@clicommon.pass_db
@click.pass_context
def lldp_interface_disable(ctx, db):
    """Disable LLDP"""
    _lldp_apply(db, set_port_enabled, ctx.parent.params['ifname'], False)


@lldp_interface.command(name='mode')
@click.argument('status', metavar='<rx-and-tx|rx-only|tx-only>',
                type=click.Choice(['rx-and-tx', 'rx-only', 'tx-only']))
@clicommon.pass_db
@click.pass_context
def lldp_interface_mode(ctx, db, status):
    """Set receive/transmit mode"""
    _lldp_apply(db, set_port_status, ctx.parent.params['ifname'], status)


@lldp_interface.command(name='default')
@clicommon.pass_db
@click.pass_context
def lldp_interface_default(ctx, db):
    """Restore global LLDP defaults"""
    _lldp_apply(db, set_port_status, ctx.parent.params['ifname'], delete=True)

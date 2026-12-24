import ipaddress
import re

import click
import netaddr
from sonic_py_common import interface as intf_util

import utilities_common.cli as clicommon

from .utils import log
from .validated_config_db_connector import ValidatedConfigDBConnector

NEIGH_TABLE = "NEIGH"
SUPPORTED_INTERFACE_TABLES = ("INTERFACE", "PORTCHANNEL_INTERFACE", "VLAN_INTERFACE")
IPV4_NAME = "IPv4"
IPV6_NAME = "IPv6"
MAC_ADDRESS_REGEX = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")
ARP_TIMEOUT_MIN = 1
ARP_TIMEOUT_MAX = 3600


#
# 'arp' group ('config arp ...')
#


@click.group(cls=clicommon.AbbreviationGroup)
def arp():
    """Static ARP/ND neighbor configuration tasks"""
    pass


def _get_interface_table(ctx, interface_name):
    table = intf_util.get_interface_table_name(interface_name)
    if table not in SUPPORTED_INTERFACE_TABLES:
        ctx.fail("'interface_name' is not valid for static ARP. "
                 "Valid interfaces: Ethernet, PortChannel, Vlan")
    return table


def _validate_ip(ctx, ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        ctx.fail("Invalid IP address '{}'".format(ip_str))

    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        ctx.fail("IP address '{}' is not a global unicast address".format(ip_str))

    return ip


def _validate_mac(ctx, mac_str):
    if not MAC_ADDRESS_REGEX.match(mac_str):
        ctx.fail("Invalid MAC address '{}' (expected aa:bb:cc:dd:ee:ff)".format(mac_str))

    mac = int(netaddr.EUI(mac_str))
    if (mac >> 40) & 0x01:
        ctx.fail("MAC address '{}' is a multicast/broadcast address".format(mac_str))


def _interface_ip_networks(config_db, table, interface_name):
    """Return the IP networks currently configured on the interface."""
    networks = []
    # ConfigDBConnector.get_table() returns tuple keys for multi-key tables
    # (e.g. ('Vlan1000', '192.168.0.1/24')), while some connectors return the
    # '|'-joined string, so accept both forms.
    for key in (config_db.get_table(table) or {}):
        if isinstance(key, tuple):
            if len(key) != 2 or key[0] != interface_name:
                continue
            ip_str = key[1]
        else:
            interface_prefix = interface_name + "|"
            if not key.startswith(interface_prefix):
                continue
            ip_str = key.split("|", 1)[1]
        try:
            network = ipaddress.ip_network(ip_str, strict=False)
        except ValueError:
            continue
        networks.append(network)
    return networks


def _find_matching_prefix(config_db, table, interface_name, ip):
    """Return the first configured subnet on the interface that contains ip."""
    for network in _interface_ip_networks(config_db, table, interface_name):
        if network.network_address.is_link_local:
            continue
        if ip in network:
            return network
    return None


def _neigh_key(interface_name, ip_str):
    # swsssdk/swsscommon ConfigDBConnector.set_entry expect a plain string key
    return "{0}|{1}".format(interface_name, ip_str)


@arp.command("add")
@click.argument("interface_name", metavar="<interface_name>", required=True)
@click.argument("ip_address", metavar="<ip_address>", required=True)
@click.argument("mac_address", metavar="<mac_address>", required=True)
@clicommon.pass_db
def add(db, interface_name, ip_address, mac_address):
    """Add a static ARP/ND neighbor

    Example:\n
        config arp add Vlan100 192.168.0.50 AA:BB:CC:DD:EE:FF
    """
    ctx = click.get_current_context()
    config_db = ValidatedConfigDBConnector(db.cfgdb)

    table = _get_interface_table(ctx, interface_name)
    ip = _validate_ip(ctx, ip_address)
    _validate_mac(ctx, mac_address)

    if _find_matching_prefix(db.cfgdb, table, interface_name, ip) is None:
        if _interface_ip_networks(db.cfgdb, table, interface_name):
            ctx.fail("No subnet-matching IP is configured on {} for {} "
                     "(the entry would never be applied)".format(interface_name, ip_address))
        click.echo("Warning: no IP is configured on {} yet; the entry will be applied "
                   "automatically once a subnet-matching IP is configured".format(interface_name))

    family = IPV4_NAME if ip.version == 4 else IPV6_NAME
    config_db.set_entry(NEIGH_TABLE, _neigh_key(interface_name, ip_address),
                        {"neigh": mac_address, "family": family})

    log.log_info("'config arp add {} {} {}' executing...".format(interface_name, ip_address, mac_address))


@arp.command("del")
@click.argument("interface_name", metavar="<interface_name>", required=True)
@click.argument("ip_address", metavar="<ip_address>", required=True)
@clicommon.pass_db
def delete(db, interface_name, ip_address):
    """Delete a static ARP/ND neighbor

    Example:\n
        config arp del Vlan100 192.168.0.50
    """
    ctx = click.get_current_context()
    config_db = ValidatedConfigDBConnector(db.cfgdb)

    _validate_ip(ctx, ip_address)

    key = _neigh_key(interface_name, ip_address)
    if not db.cfgdb.get_entry(NEIGH_TABLE, key):
        ctx.fail("Static neighbor {}|{} is not configured".format(interface_name, ip_address))

    config_db.set_entry(NEIGH_TABLE, key, None)

    log.log_info("'config arp del {} {}' executing...".format(interface_name, ip_address))

#
# 'arp-timeout' command ('config arp-timeout <seconds>')
#


def _validate_timeout(ctx, seconds):
    if not ARP_TIMEOUT_MIN <= seconds <= ARP_TIMEOUT_MAX:
        ctx.fail("Invalid aging time {} (allowed range {}..{} seconds)".format(
            seconds, ARP_TIMEOUT_MIN, ARP_TIMEOUT_MAX))
    return str(seconds)


@click.command('arp-timeout')
@click.argument('seconds', metavar='<seconds>', required=True, type=int)
@clicommon.pass_db
def arp_timeout(db, seconds):
    """Set the global dynamic ARP/ND aging time in seconds, applied to every L3 interface

    Configure the platform default to restore it. Example:\n
        config arp-timeout 300
    """
    ctx = click.get_current_context()
    config_db = ValidatedConfigDBConnector(db.cfgdb)

    timeout_value = _validate_timeout(ctx, seconds)

    config_db.mod_entry('DEVICE_METADATA', 'localhost', {"arp_timeout": timeout_value})

    log.log_info("'config arp-timeout {}' executing...".format(seconds))

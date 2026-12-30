import ipaddress
import re

import click

import utilities_common.cli as clicommon

MONITOR_LINK_GROUP_TABLE = "MONITOR_LINK_GROUP"
MONITORED_LINKS = "monitored-links"
MANAGED_LINKS = "managed-links"
MONITORED_BGP_NEIGHBORS = "monitored-bgp-neighbors"
MIN_MONITORED_LINKS = "min-monitored-links"
LINK_UP_DELAY = "link-up-delay"
DESCRIPTION = "description"
MEMBER_PROPAGATION = "member-propagation"

# Keep in sync with cfgmgr/monitorlinkgroupmgr.cpp.
MAX_MIN_MONITORED_LINKS = 1024
MAX_LINK_UP_DELAY_SEC = 3600

# YANG leaf constraints for the group name; '|' is excluded on purpose --
# it is the CONFIG_DB TABLE|key separator. Matched with re.fullmatch, the
# Python counterpart of YANG's implicit full-string anchoring.
GROUP_NAME_PATTERN = r"[a-zA-Z0-9_-]+"
GROUP_NAME_MAX_LEN = 128
MAX_DESCRIPTION_LEN = 255


def get_group(config_db, group_name):
    """Return the group entry dict, or None when the group does not exist."""
    return config_db.get_entry(MONITOR_LINK_GROUP_TABLE, group_name)


def require_group(config_db, group_name):
    entry = get_group(config_db, group_name)
    if not entry:
        raise click.ClickException("Monitor link group '{}' does not exist".format(group_name))
    return entry


def validate_group_name(group_name):
    """Enforce the YANG leaf constraints so a '|' in the name can never
    break the CONFIG_DB TABLE|key single-separator convention."""
    if not 1 <= len(group_name) <= GROUP_NAME_MAX_LEN:
        raise click.ClickException("group name must be 1..128 characters")
    if not re.fullmatch(GROUP_NAME_PATTERN, group_name):
        raise click.ClickException("group name allows only alphanumerics, '_' and '-'")


def validate_description(description):
    """Single source of the description length rule, shared by the add and
    description update paths."""
    if not 1 <= len(description) <= MAX_DESCRIPTION_LEN:
        raise click.ClickException("description must be 1..255 characters")


def parse_links(value):
    # config load stores YANG leaf-lists as JSON arrays while the CLI writes
    # CSV strings; normalize both shapes before splitting.
    if isinstance(value, (list, tuple)):
        value = ",".join(str(item) for item in value)
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def format_links(links):
    return ",".join(links)


def validate_interface(config_db, interface_name):
    """Reject names that are neither a configured PORT nor a configured PortChannel."""
    if config_db.get_entry("PORT", interface_name) or config_db.get_entry("PORTCHANNEL", interface_name):
        return
    raise click.ClickException(
        "'{}' is not a configured PORT or PORTCHANNEL".format(interface_name)
    )


def validate_peer_ip(peer_ip):
    """Monitored peers are keyed by bare IP in NEIGH_STATE_TABLE (default VRF
    only, D1); reject anything ip_address() cannot parse so a typo cannot
    silently monitor nothing. Returns the canonical str(ip_address) form so
    differently spelled IPv6 addresses ("0:0::1" vs "::1") collapse into one
    NEIGH_STATE_TABLE key instead of two entries that stay unknown forever."""
    try:
        return str(ipaddress.ip_address(peer_ip))
    except ValueError:
        raise click.ClickException(
            "'{}' is not a valid IPv4/IPv6 address".format(peer_ip)
        )


def update_bgp_neighbors(config_db, group_name, peer_ips, add):
    entry = require_group(config_db, group_name)
    current = parse_links(entry.get(MONITORED_BGP_NEIGHBORS))

    for peer_ip in peer_ips:
        peer_ip = validate_peer_ip(peer_ip)
        if add:
            if peer_ip not in current:
                current.append(peer_ip)
        else:
            if peer_ip not in current:
                raise click.ClickException(
                    "'{}' is not configured as {} in group '{}'".format(
                        peer_ip, MONITORED_BGP_NEIGHBORS, group_name)
                )
            current.remove(peer_ip)

    if not add:
        try:
            min_links = int(entry.get(MIN_MONITORED_LINKS) or 1)
        except ValueError:
            min_links = 1
        monitored = parse_links(entry.get(MONITORED_LINKS))
        if len(monitored) + len(current) < min_links:
            raise click.ClickException(
                "min-monitored-links is {}; lower it before removing monitored-bgp-neighbors "
                "(config monitor-link-group min-monitored-links {} {})".format(
                    min_links, group_name, len(monitored) + len(current))
            )

    entry[MONITORED_BGP_NEIGHBORS] = format_links(current)
    write_group(config_db, group_name, entry)


def write_group(config_db, group_name, entry):
    """Persist the whole entry; empty link lists are dropped (empty leaf-list fails YANG)."""
    for field in (MONITORED_LINKS, MANAGED_LINKS, MONITORED_BGP_NEIGHBORS):
        links = parse_links(entry.get(field))
        if links:
            entry[field] = format_links(links)
        else:
            entry.pop(field, None)
    # CONFIG_DB cannot hold an empty hash (set_entry with {} deletes the key),
    # so an entry with no fields left is kept alive with link-up-delay 0 --
    # the default, so it is a no-op for the daemon until real links are added.
    if not entry:
        entry[LINK_UP_DELAY] = "0"
    config_db.set_entry(MONITOR_LINK_GROUP_TABLE, group_name, entry)


def update_links(config_db, group_name, field, interfaces, add):
    entry = require_group(config_db, group_name)
    other_field = MANAGED_LINKS if field == MONITORED_LINKS else MONITORED_LINKS
    current = parse_links(entry.get(field))
    other = parse_links(entry.get(other_field))

    for interface_name in interfaces:
        validate_interface(config_db, interface_name)
        if add:
            if interface_name in other:
                raise click.ClickException(
                    "'{}' is already configured as {} in group '{}'".format(
                        interface_name, other_field, group_name)
                )
            if interface_name not in current:
                current.append(interface_name)
        else:
            if interface_name not in current:
                raise click.ClickException(
                    "'{}' is not configured as {} in group '{}'".format(
                        interface_name, field, group_name)
                )
            current.remove(interface_name)

    if not add and field == MONITORED_LINKS:
        try:
            min_links = int(entry.get(MIN_MONITORED_LINKS) or 1)
        except ValueError:
            min_links = 1
        # The threshold counts every monitored object (links + BGP neighbors),
        # so removals may proceed while the combined total still covers it.
        neighbors = parse_links(entry.get(MONITORED_BGP_NEIGHBORS))
        if len(current) + len(neighbors) < min_links:
            raise click.ClickException(
                "min-monitored-links is {}; lower it before removing monitored-links "
                "(config monitor-link-group min-monitored-links {} {})".format(
                    min_links, group_name, len(current) + len(neighbors))
            )

    entry[field] = format_links(current)
    write_group(config_db, group_name, entry)


@click.group(name="monitor-link-group")
def monitor_link_group():
    """Monitor link group (uplink state tracking) configuration"""


@monitor_link_group.command("add")
@click.argument("group_name")
@click.option("--monitored-links", default=None,
              help="Comma separated monitored interfaces (EthernetN or PortChannelN)")
@click.option("--monitored-bgp-neighbors", default=None,
              help="Comma separated monitored BGP peer IPs (IPv4/IPv6)")
@click.option("--managed-links", default=None,
              help="Comma separated managed interfaces (EthernetN or PortChannelN)")
@click.option("--description", default=None, help="Free-form description, 1..255 characters")
@click.option("--min-monitored-links", type=click.IntRange(0, MAX_MIN_MONITORED_LINKS), default=None,
              help="Monitored objects (links + BGP neighbors) that must be up for the "
                   "group to be up (default 1)")
@click.option("--link-up-delay", type=click.IntRange(0, MAX_LINK_UP_DELAY_SEC), default=None,
              help="Seconds to wait before bringing the group up (default 0)")
@clicommon.pass_db
def add_group(db, group_name, monitored_links, monitored_bgp_neighbors, managed_links,
              description, min_monitored_links, link_up_delay):
    """Create a monitor link group"""
    config_db = db.cfgdb
    validate_group_name(group_name)
    if get_group(config_db, group_name):
        raise click.ClickException("Monitor link group '{}' already exists".format(group_name))

    monitored = parse_links(monitored_links)
    managed = parse_links(managed_links)
    # Canonicalize (IPv6 spellings collapse to one form) and fold duplicates so
    # the stored CSV matches what the monitored-bgp-neighbors add subcommand
    # would keep.
    neighbors = []
    for peer_ip in parse_links(monitored_bgp_neighbors):
        peer_ip = validate_peer_ip(peer_ip)
        if peer_ip not in neighbors:
            neighbors.append(peer_ip)

    for interface_name in monitored + managed:
        validate_interface(config_db, interface_name)

    overlap = set(monitored) & set(managed)
    if overlap:
        raise click.ClickException(
            "{} cannot be both monitored and managed in the same group".format(
                ", ".join(sorted(overlap)))
        )

    # Same unified message as the min-monitored-links setter; the neighbors
    # passed on this very add count toward the monitored objects.
    if min_monitored_links is not None and min_monitored_links > len(monitored) + len(neighbors):
        raise click.ClickException(
            "min-monitored-links ({}) cannot exceed the number of monitored objects "
            "({} links + {} bgp neighbors)".format(
                min_monitored_links, len(monitored), len(neighbors))
        )

    entry = {}
    if monitored:
        entry[MONITORED_LINKS] = format_links(monitored)
    if neighbors:
        entry[MONITORED_BGP_NEIGHBORS] = format_links(neighbors)
    if managed:
        entry[MANAGED_LINKS] = format_links(managed)
    if description is not None:
        validate_description(description)
        entry[DESCRIPTION] = description
    if min_monitored_links is not None:
        entry[MIN_MONITORED_LINKS] = str(min_monitored_links)
    if link_up_delay is not None:
        entry[LINK_UP_DELAY] = str(link_up_delay)

    write_group(config_db, group_name, entry)
    click.echo("Monitor link group '{}' added".format(group_name))


@monitor_link_group.command("delete")
@click.argument("group_name")
@clicommon.pass_db
def delete_group(db, group_name):
    """Delete a monitor link group"""
    validate_group_name(group_name)
    require_group(db.cfgdb, group_name)
    db.cfgdb.set_entry(MONITOR_LINK_GROUP_TABLE, group_name, None)
    click.echo("Monitor link group '{}' deleted".format(group_name))


@monitor_link_group.group("monitored-links")
def monitored_links():
    """Manage the monitored-links (formerly uplinks) of a group"""


@monitored_links.command("add")
@click.argument("group_name")
@click.argument("interfaces")
@clicommon.pass_db
def monitored_links_add(db, group_name, interfaces):
    """Add one or more monitored-links. Comma separated, e.g. Ethernet0,Ethernet4"""
    update_links(db.cfgdb, group_name, MONITORED_LINKS, parse_links(interfaces), add=True)
    click.echo("Updated {} for group '{}'".format(MONITORED_LINKS, group_name))


@monitored_links.command("remove")
@click.argument("group_name")
@click.argument("interfaces")
@clicommon.pass_db
def monitored_links_remove(db, group_name, interfaces):
    """Remove one or more monitored-links. Comma separated, e.g. Ethernet0,Ethernet4"""
    update_links(db.cfgdb, group_name, MONITORED_LINKS, parse_links(interfaces), add=False)
    click.echo("Updated {} for group '{}'".format(MONITORED_LINKS, group_name))


@monitor_link_group.group("managed-links")
def managed_links():
    """Manage the managed-links (formerly downlinks) of a group"""


@managed_links.command("add")
@click.argument("group_name")
@click.argument("interfaces")
@clicommon.pass_db
def managed_links_add(db, group_name, interfaces):
    """Add one or more managed-links. Comma separated, e.g. Ethernet0,Ethernet4"""
    update_links(db.cfgdb, group_name, MANAGED_LINKS, parse_links(interfaces), add=True)
    click.echo("Updated {} for group '{}'".format(MANAGED_LINKS, group_name))


@managed_links.command("remove")
@click.argument("group_name")
@click.argument("interfaces")
@clicommon.pass_db
def managed_links_remove(db, group_name, interfaces):
    """Remove one or more managed-links. Comma separated, e.g. Ethernet0,Ethernet4"""
    update_links(db.cfgdb, group_name, MANAGED_LINKS, parse_links(interfaces), add=False)
    click.echo("Updated {} for group '{}'".format(MANAGED_LINKS, group_name))


@monitor_link_group.group("monitored-bgp-neighbors")
def monitored_bgp_neighbors():
    """Manage the monitored BGP neighbors (session state) of a group"""


@monitored_bgp_neighbors.command("add")
@click.argument("group_name")
@click.argument("peer_ips")
@clicommon.pass_db
def monitored_bgp_neighbors_add(db, group_name, peer_ips):
    """Add one or more monitored BGP neighbors. Comma separated peer IPs"""
    update_bgp_neighbors(db.cfgdb, group_name, parse_links(peer_ips), add=True)
    click.echo("Updated {} for group '{}'".format(MONITORED_BGP_NEIGHBORS, group_name))


@monitored_bgp_neighbors.command("remove")
@click.argument("group_name")
@click.argument("peer_ips")
@clicommon.pass_db
def monitored_bgp_neighbors_remove(db, group_name, peer_ips):
    """Remove one or more monitored BGP neighbors. Comma separated peer IPs"""
    update_bgp_neighbors(db.cfgdb, group_name, parse_links(peer_ips), add=False)
    click.echo("Updated {} for group '{}'".format(MONITORED_BGP_NEIGHBORS, group_name))


@monitor_link_group.command("min-monitored-links")
@click.argument("group_name")
@click.argument("count", type=click.IntRange(0, MAX_MIN_MONITORED_LINKS))
@clicommon.pass_db
def set_min_monitored_links(db, group_name, count):
    """Set the min-monitored-links threshold of a group"""
    entry = require_group(db.cfgdb, group_name)
    # Same unified count as the YANG must constraint: monitored-links plus
    # monitored-bgp-neighbors. 0 means the threshold is always met.
    monitored = parse_links(entry.get(MONITORED_LINKS))
    neighbors = parse_links(entry.get(MONITORED_BGP_NEIGHBORS))
    if count > len(monitored) + len(neighbors):
        raise click.ClickException(
            "min-monitored-links ({}) cannot exceed the number of monitored objects "
            "({} links + {} bgp neighbors)".format(
                count, len(monitored), len(neighbors))
        )
    entry[MIN_MONITORED_LINKS] = str(count)
    write_group(db.cfgdb, group_name, entry)


@monitor_link_group.command("link-up-delay")
@click.argument("group_name")
@click.argument("seconds", type=click.IntRange(0, MAX_LINK_UP_DELAY_SEC))
@clicommon.pass_db
def set_link_up_delay(db, group_name, seconds):
    """Set the link-up-delay of a group in seconds"""
    entry = require_group(db.cfgdb, group_name)
    entry[LINK_UP_DELAY] = str(seconds)
    write_group(db.cfgdb, group_name, entry)


@monitor_link_group.command("description")
@click.argument("group_name")
@click.argument("description")
@clicommon.pass_db
def set_description(db, group_name, description):
    """Set the description of a group"""
    validate_description(description)
    entry = require_group(db.cfgdb, group_name)
    entry[DESCRIPTION] = description
    write_group(db.cfgdb, group_name, entry)


@monitor_link_group.command("member-propagation")
@click.argument("group_name")
@click.argument("state", type=click.Choice(["enable", "disable"]))
@clicommon.pass_db
def set_member_propagation(db, group_name, state):
    """Enable or disable member propagation of a group's managed PortChannels

    When enabled (the default), forcing a managed PortChannel down also forces
    its member ports so the partner bond fails over immediately. When disabled,
    only the PortChannel itself is taken down."""
    validate_group_name(group_name)
    entry = require_group(db.cfgdb, group_name)
    entry[MEMBER_PROPAGATION] = "true" if state == "enable" else "false"
    write_group(db.cfgdb, group_name, entry)
    click.echo("Member propagation of group '{}' {}".format(
        group_name, "enabled" if state == "enable" else "disabled"))

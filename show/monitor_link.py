#!/usr/bin/env python3

import time
from datetime import datetime, timezone

import click
from tabulate import tabulate
from natsort import natsorted
import utilities_common.cli as clicommon
import utilities_common.multi_asic as multi_asic_util

# NEIGH_STATE_TABLE.state value counted as up; fixed exact match (not
# configurable), so any other value fail-safes to DOWN.
BGP_ESTABLISHED_STATE = 'Established'


def get_monitor_link_member_info(state_db, interface_name):
    """Get monitor link member information from STATE_DB"""
    member_key = f"MONITOR_LINK_GROUP_MEMBER|{interface_name}"
    member_data = state_db.get_all(state_db.STATE_DB, member_key)

    if not member_data:
        return None

    return {
        'state': member_data.get('state', ''),
        'down_due_to': member_data.get('down_due_to', '')
    }


def get_interface_status_multi_ns(db, interface_name, ns_list):
    """Member operational status, probing each namespace's STATE_DB in turn so
    monitored links homed in a non-default namespace stop rendering N/A on
    multi-ASIC platforms. Default namespace is probed first, so single-ASIC
    behavior is unchanged."""
    for namespace in ns_list:
        state_db = db.db_clients.get(namespace, db.db)
        status = clicommon.get_interface_operational_status(state_db, interface_name)
        if status != 'N/A':
            return status
    return 'N/A'


def get_monitor_link_member_info_multi_ns(db, interface_name, ns_list):
    """Same namespace walk as get_interface_status_multi_ns, for the
    MONITOR_LINK_GROUP_MEMBER down-reason lookup."""
    for namespace in ns_list:
        state_db = db.db_clients.get(namespace, db.db)
        member_info = get_monitor_link_member_info(state_db, interface_name)
        if member_info:
            return member_info
    return None


def get_config_admin_status(db, interface_name):
    """CONFIG_DB admin intent for a physical/LAG row: PORT first, PORTCHANNEL
    fallback (PORT carries every physical member, PORTCHANNEL the
    aggregates). Read from the default-namespace CONFIG_DB handle, mirroring
    the not-yet-published group fallback. '' when nothing is configured.

    A failing or malformed CONFIG read must never break row rendering: the
    row still renders with the MLG/oper view."""
    for table in ('PORT', 'PORTCHANNEL'):
        try:
            entry = db.cfgdb.get_entry(table, interface_name)
        except Exception:
            continue
        if isinstance(entry, dict) and entry:
            return (entry.get('admin_status') or '').strip()
    return ''


def get_managed_row_display(db, interface_name, ns_list):
    """(status, reason) for a managed row. Attribution priority (first hit
    wins, single reason value) — cause before effect:

      1. CONFIG_DB admin_status=down -> DOWN, 'Admin down'
         (a user shutdown is never attributed to MLG, whether or not a
          group is also forcing the port down)
      2. MLG force_down              -> DOWN, 'Down due to group <groups>'
         (MLG suppression is the cause; the oper down it produces is its
          necessary result and is not attributed separately)
      3. oper down                   -> DOWN, 'Oper down'
         (no MLG suppression, no admin intent: a genuine link break)
      4. otherwise                   -> UP, no reason

    Status is always the final effective state (admin/oper/MLG combined),
    so a port that is actually held down never renders UP."""
    member_info = get_monitor_link_member_info_multi_ns(db, interface_name, ns_list)
    force_down = bool(member_info) and member_info.get('state') == 'force_down'
    config_admin = get_config_admin_status(db, interface_name)
    oper_status = get_interface_status_multi_ns(db, interface_name, ns_list)

    status = 'DOWN' if (config_admin == 'down' or oper_status == 'DOWN' or force_down) else 'UP'

    if config_admin == 'down':
        return status, 'Admin down'
    if force_down:
        down_due_to = member_info.get('down_due_to', '') if member_info else ''
        if down_due_to:
            return status, f"Down due to group {down_due_to}"
    if oper_status == 'DOWN':
        return status, 'Oper down'
    return status, ''


def get_monitored_row_display(db, interface_name, ns_list):
    """(status, reason) for a monitored row. Attribution priority (first hit
    wins, single reason value):

      1. CONFIG_DB admin_status=down -> DOWN, 'Admin down'
         (applies to monitored links too: a port shut down by the user is
          not a link failure)
      2. oper down                   -> DOWN, 'Oper down'
      3. otherwise                   -> Status is the operational state
                                        (oper_status preferred, netdev
                                        fallback), no reason"""
    config_admin = get_config_admin_status(db, interface_name)
    oper_status = get_interface_status_multi_ns(db, interface_name, ns_list)

    if config_admin == 'down':
        return 'DOWN', 'Admin down'
    if oper_status == 'DOWN':
        return 'DOWN', 'Oper down'
    return oper_status, ''


def get_bgp_neighbor_state_multi_ns(db, peer_ip, ns_list):
    """Raw NEIGH_STATE_TABLE.state for a BGP peer (BMP-driven, table shared
    with SNMP). Namespace walk mirrors get_interface_status_multi_ns. Returns
    None when no entry exists (fail-safe DOWN), '' when the entry exists but
    carries no state field yet."""
    for namespace in ns_list:
        state_db = db.db_clients.get(namespace, db.db)
        data = state_db.get_all(state_db.STATE_DB, f"NEIGH_STATE_TABLE|{peer_ip}")
        if data:
            return data.get('state', '')
    return None


def get_bgp_neighbor_member_status(db, peer_ip, ns_list):
    """(status, reason) for a monitored BGP neighbor row: exactly Established
    counts as up; anything else — including a missing NEIGH_STATE_TABLE entry
    — fail-safes to DOWN immediately. The reason column carries the raw
    session state only (Established / Idle / ... / N/A), which is
    self-explanatory without a legend."""
    state_val = get_bgp_neighbor_state_multi_ns(db, peer_ip, ns_list)
    if state_val is not None and state_val == BGP_ESTABLISHED_STATE:
        return 'UP', state_val
    return 'DOWN', state_val if state_val is not None else 'N/A'


def parse_group_interfaces(monitored_str, managed_str, neighbors_str=None):
    """Build the [{'name', 'link_type'}] member list from the CSV link fields.
    BGP neighbors are members keyed by peer IP; their session state comes from
    NEIGH_STATE_TABLE, not from the interface tables."""
    def as_csv(value):
        # config load stores YANG leaf-lists as JSON arrays while the CLI
        # writes CSV strings; normalize both shapes before splitting.
        if isinstance(value, (list, tuple)):
            return ','.join(str(item).strip() for item in value)
        return value or ''

    interfaces = []
    for monitored in as_csv(monitored_str).split(','):
        monitored = monitored.strip()
        if monitored:
            interfaces.append({'name': monitored, 'link_type': 'monitored'})
    for peer in as_csv(neighbors_str).split(','):
        peer = peer.strip()
        if peer:
            interfaces.append({'name': peer, 'link_type': 'monitored-bgp-neighbor'})
    for managed in as_csv(managed_str).split(','):
        managed = managed.strip()
        if managed:
            interfaces.append({'name': managed, 'link_type': 'managed'})
    return interfaces


def get_monitor_link_groups(state_db):
    """Get all monitor link groups from STATE_DB"""
    groups = {}

    # Get all monitor link group states (which contain all the info we need)
    state_keys = state_db.keys(state_db.STATE_DB, 'MONITOR_LINK_GROUP_STATE|*')
    for key in state_keys or []:
        group_name = key.split('|', 1)[1] if '|' in key else key
        state_data = state_db.get_all(state_db.STATE_DB, key)
        if state_data:
            interfaces = parse_group_interfaces(state_data.get('monitored-links', ''),
                                                state_data.get('managed-links', ''),
                                                state_data.get('monitored-bgp-neighbors', ''))

            # Handle empty values by providing defaults
            description = state_data.get('description', '').strip()
            min_monitored_links = state_data.get('link_up_threshold', '').strip() or '1'
            linkup_delay = state_data.get('link_up_delay', '').strip() or '0'

            groups[group_name] = {
                'description': description or group_name,
                'min_monitored_links': min_monitored_links,
                'linkup_delay': linkup_delay,
                'interfaces': interfaces,
                'state': state_data.get('state', 'unknown'),
                # PR-A fields (all optional; legacy groups render unchanged when absent)
                'last_state_change_time': state_data.get('last_state_change_time', '').strip(),
                'last_state_change_from': state_data.get('last_state_change_from', '').strip(),
                'last_state_change_to': state_data.get('last_state_change_to', '').strip(),
                'pending_start_time': state_data.get('pending_start_time', '').strip(),
                'total_transitions': state_data.get('total_transitions', '0'),
                # Set by intfmgrd when it refused the CONFIG_DB entry (e.g. dependency cycle).
                'config_error': state_data.get('config_error', '').strip(),
                # Published by intfmgrd; absent on legacy rows renders as the default (enabled).
                'member_propagation': state_data.get('member-propagation', '').strip() or 'true',
            }

    return groups


def get_configured_monitor_link_groups(cfg_db):
    """Groups present in CONFIG_DB but not yet published to STATE_DB by intfmgrd
    (daemon down, entry not yet processed). Used by 'show monitor-link-group'
    so configured groups stay visible before they take effect."""
    groups = {}
    for group_name, entry in (cfg_db.get_table('MONITOR_LINK_GROUP') or {}).items():
        entry = entry or {}
        groups[group_name] = {
            'description': entry.get('description', '').strip() or group_name,
            'min_monitored_links': entry.get('min-monitored-links', '').strip() or '1',
            'linkup_delay': entry.get('link-up-delay', '').strip() or '0',
            'interfaces': parse_group_interfaces(entry.get('monitored-links', ''),
                                                 entry.get('managed-links', ''),
                                                 entry.get('monitored-bgp-neighbors', '')),
            'state': 'not applied',
            'last_state_change_time': '',
            'last_state_change_from': '',
            'last_state_change_to': '',
            'pending_start_time': '',
            'total_transitions': '0',
            'config_error': '',
            'member_propagation': entry.get('member-propagation', '').strip() or 'true',
        }
    return groups


def format_last_change(group_data):
    """Return 'YYYY-MM-DD HH:MM:SS UTC (FROM -> TO)' or None if no transition recorded."""
    epoch_str = group_data.get('last_state_change_time', '')
    if not epoch_str:
        return None
    try:
        epoch = int(epoch_str)
    except ValueError:
        return None
    ts = datetime.fromtimestamp(epoch, tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    from_state = group_data.get('last_state_change_from', '').upper() or '?'
    to_state = group_data.get('last_state_change_to', '').upper() or '?'
    return f"{ts} ({from_state} -> {to_state})"


def format_linkup_delay(group_data):
    """Return 'N seconds' baseline. When state is PENDING and pending_start_time is set:
      - '(elapsed: Xs, remaining: Ys)' while inside the delay window
      - '(elapsed: Xs, OVERDUE by Ys)' once raw elapsed > delay (surfaces a stuck timer
        instead of silently clamping the display to 100%)
    """
    delay_str = group_data.get('linkup_delay', '0')
    base = f"{delay_str} seconds"

    if group_data.get('state', '').lower() != 'pending':
        return base

    try:
        delay = int(delay_str)
    except ValueError:
        return base
    if delay <= 0:
        return base

    pending_start_str = group_data.get('pending_start_time', '')
    if not pending_start_str:
        return base
    try:
        pending_start = int(pending_start_str)
    except ValueError:
        return base

    now = int(time.time())
    raw_elapsed = max(0, now - pending_start)
    if raw_elapsed > delay:
        overdue = raw_elapsed - delay
        return f"{base} (elapsed: {raw_elapsed}s, OVERDUE by {overdue}s)"

    remaining = delay - raw_elapsed
    return f"{base} (elapsed: {raw_elapsed}s, remaining: {remaining}s)"


def format_transitions(group_data):
    """Return 'N' (total transitions count); blank string forces show CLI to omit
    the line cleanly. Total is the count of all observed state transitions; a full
    UP/DOWN cycle bumps it by 2."""
    return group_data.get('total_transitions', '0') or '0'


def format_group_state(state):
    """Format group state with colors"""
    if state.lower() == 'up':
        return click.style("UP", fg='green', bold=True)
    elif state.lower() == 'down':
        return click.style("DOWN", fg='red', bold=True)
    else:
        return click.style(state.upper(), fg='yellow', bold=True)


@click.command(name='monitor-link-group')
@click.argument('group_name', required=False)
@multi_asic_util.multi_asic_click_option_namespace
@clicommon.pass_db
def monitor_link(db, group_name, namespace):
    """Show monitor link information for all groups or a specific group

    Group entries are read from the default namespace; --namespace/-n limits
    which namespaces are searched for member interface status."""
    ns_list = multi_asic_util.multi_asic_get_ns_list(namespace)

    # Get monitor link groups from STATE_DB (contains all needed info)
    groups = get_monitor_link_groups(db.db)
    # CONFIG_DB fallback keeps groups visible before intfmgrd publishes them
    for cfg_group_name, cfg_group in get_configured_monitor_link_groups(db.cfgdb).items():
        if cfg_group_name not in groups:
            groups[cfg_group_name] = cfg_group

    if not groups:
        click.echo("No monitor link groups configured")
        return

    # Filter by specific group if provided
    if group_name:
        if group_name not in groups:
            click.echo(f"Monitor link group '{group_name}' not found")
            return
        groups = {group_name: groups[group_name]}

    # Display information for each group
    for name in natsorted(groups.keys()):
        group_data = groups[name]

        # Count monitored / managed interfaces and monitored BGP neighbors
        monitored_count = len([intf for intf in group_data['interfaces']
                              if intf['link_type'] == 'monitored'])
        neighbor_count = len([intf for intf in group_data['interfaces']
                             if intf['link_type'] == 'monitored-bgp-neighbor'])
        managed_count = len([intf for intf in group_data['interfaces']
                            if intf['link_type'] == 'managed'])

        # Always calculate monitored objects up for real-time accuracy; the
        # threshold spans links and BGP neighbors alike. Split counters feed
        # the (links X/Y, bgp M/N) suffix shown on mixed groups.
        links_up = 0
        bgp_up = 0
        for intf in group_data['interfaces']:
            if intf['link_type'] == 'monitored':
                status = get_interface_status_multi_ns(db, intf['name'], ns_list)
                if status == 'UP':
                    links_up += 1
            elif intf['link_type'] == 'monitored-bgp-neighbor':
                status, _ = get_bgp_neighbor_member_status(db, intf['name'], ns_list)
                if status == 'UP':
                    bgp_up += 1
        actual_monitored_up = links_up + bgp_up
        monitored_up_count_display = f"{actual_monitored_up}/{monitored_count + neighbor_count}"
        if neighbor_count:
            monitored_up_count_display += (f" (links {links_up}/{monitored_count}, "
                                           f"bgp {bgp_up}/{neighbor_count})")

        # Display group header
        click.echo(f"Monitor Link Group: {name}")
        click.echo("=" * (len(name) + 20))
        click.echo(f"Description:           {group_data['description']}")
        click.echo(f"State:                 {format_group_state(group_data.get('state', 'unknown'))}")
        if group_data.get('config_error'):
            click.echo(click.style(
                f"Config error:          {group_data['config_error']}", fg='red', bold=True))
        click.echo(f"Monitored Up:          {monitored_up_count_display}")
        click.echo(f"Min-monitored-links:   {group_data['min_monitored_links']}")
        click.echo(f"Link-up-delay:         {format_linkup_delay(group_data)}")
        # Nit-a: whether managed PortChannels drag their member ports down;
        # 'true' (absent legacy field) renders as enabled.
        member_prop = group_data.get('member_propagation', 'true')
        prop_display = 'disabled' if member_prop == 'false' else 'enabled'
        click.echo(f"Member propagation:    {prop_display}")
        last_change = format_last_change(group_data)
        if last_change:
            click.echo(f"Last change:           {last_change}")
        click.echo(f"Transitions:           {format_transitions(group_data)}")
        total_interfaces = len(group_data['interfaces'])
        if neighbor_count:
            neighbor_label = 'monitored-bgp-neighbor' if neighbor_count == 1 else 'monitored-bgp-neighbors'
            click.echo(f"Total Interfaces:      {total_interfaces} "
                       f"({monitored_count} monitored, {managed_count} managed, "
                       f"{neighbor_count} {neighbor_label})")
        else:
            click.echo(f"Total Interfaces:      {total_interfaces} "
                       f"({monitored_count} monitored, {managed_count} managed)")
        click.echo()

        # Display interfaces table; groups with no links render the header row
        # only. The "Interfaces:" label and its rule are echoed after the table
        # is rendered, because the rule width follows the table width.

        # Sort by link type (monitored links, then BGP neighbors, then managed)
        # and then by name. natsorted keeps Ethernet9 before Ethernet10 and
        # orders peer IPs numerically (10.0.0.2 < 10.0.0.10) where a plain
        # string compare would get both wrong.
        link_type_priority = {'monitored': 0, 'monitored-bgp-neighbor': 1, 'managed': 2}

        def sort_key(interface):
            return (link_type_priority.get(interface['link_type'], 3), interface['name'])

        sorted_interfaces = natsorted(group_data['interfaces'], key=sort_key)

        table_data = []
        headers = ['Interface', 'Link Type', 'Status', 'Reason']

        # Compact display label for the peer rows; the internal tag stays
        # 'monitored-bgp-neighbor' so sort/count plumbing is untouched.
        link_type_labels = {'monitored-bgp-neighbor': 'bgp-peer'}

        for interface in sorted_interfaces:
            reason = ""

            if interface['link_type'] == 'monitored-bgp-neighbor':
                interface_status, reason = get_bgp_neighbor_member_status(
                    db, interface['name'], ns_list)
            elif interface['link_type'] == 'managed':
                # User intent wins: effective admin state and attribution
                # priority (Admin down > MLG group), see
                # get_managed_row_display.
                interface_status, reason = get_managed_row_display(
                    db, interface['name'], ns_list)
            else:
                interface_status, reason = get_monitored_row_display(
                    db, interface['name'], ns_list)

            table_data.append([
                interface['name'],
                link_type_labels.get(interface['link_type'], interface['link_type']),
                interface_status,
                reason
            ])

        table_str = tabulate(table_data, headers=headers, tablefmt='simple')

        # The rule under the label follows the rendered table width; the old
        # fixed 50 was always shorter than a populated table.
        table_width = max(len(line) for line in table_str.splitlines())

        click.echo("Interfaces:")
        click.echo("-" * table_width)
        click.echo(table_str)

        click.echo()  # Add spacing between groups

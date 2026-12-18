#!/usr/bin/env python
"""
Backend for the SONiC ACL config CLI ("config acl add/remove table/rule"):
validation, safety checks and CONFIG_DB writes.

- validate_table / add_acl_table: table creation (services whitelist, port conflicts)
- validate_rule / add_acl_rule: rule creation (field matrix, IP-version checks)
- normalize_*: CLI value normalization
- check_ctrlplane_effective / check_lockout: management-session lockout protection
- apply_to_hw: CONFIG_DB write with STATE_DB verification and rollback

Rules are written directly to CONFIG_DB without YANG validation, like the
existing "acl-loader update" path (orchagent/caclmgrd consume the entries).
"""

import ipaddress
import os
import re
import time

import click

from swsscommon.swsscommon import SonicV2Connector

from acl_loader.main import AclLoader, AclAction


# Exit codes used by this backend.  Exit code 3 is reserved for IP version
# conflicts so that automation can distinguish them from generic failures.
EXIT_GENERAL_ERROR = 1
EXIT_IP_VERSION_MIXED = 3

# CLI priority range; kept separate from AclLoader.min/max_priority, which the
# legacy acl-loader full path uses to synthesize priorities (main.py:840/:886).
MIN_PRIORITY = 0
MAX_PRIORITY = 65535

# CONFIG_DB tables
ACL_TABLE = "ACL_TABLE"
ACL_RULE = "ACL_RULE"
MIRROR_SESSION_TABLE = "MIRROR_SESSION"

# STATE_DB tables used to confirm the data plane programming result
STATE_DB = "STATE_DB"
STATE_ACL_TABLE = "ACL_TABLE_TABLE"
STATE_ACL_RULE = "ACL_RULE_TABLE"

# Only these types are supported; other ACL_TABLE_TYPE values are rejected.
SUPPORTED_TABLE_TYPES = ("CTRLPLANE", "L3", "MIRROR")

# Management plane service whitelist, aligned with the ACL_SERVICES
# dictionary consumed by caclmgrd (sonic-host-services caclmgrd.py:99-129).
CTRLPLANE_SERVICES = ("ANY", "NTP", "SNMP", "SSH", "REDFISH", "EXTERNAL_CLIENT")

# CTRLPLANE subset evaluated by caclmgrd.  IP_PROTOCOL is excluded: the
# protocol comes from the table services and writing it has no effect.
CTRLPLANE_MATCH_OPTIONS = ("src_ip", "dst_ip", "in_ports", "tcp_flags")
CTRLPLANE_EXTERNAL_MATCH_OPTIONS = ("l4_dst_port", "l4_dst_port_range")

# Match option -> allowed data plane table types.
# src_ip/dst_ip map to SRC_IP or SRC_IPV6 by address family; all listed
# options are in the L3/MIRROR default match sets.
MATCH_OPTION_MATRIX = {
    "src_ip": ("L3", "MIRROR"),
    "dst_ip": ("L3", "MIRROR"),
    "in_ports": ("L3", "MIRROR"),
    "ip_type": ("L3", "MIRROR"),
    "ip_protocol": ("L3", "MIRROR"),
    "ether_type": ("L3", "MIRROR"),
    "tcp_flags": ("L3", "MIRROR"),
    "l4_src_port": ("L3", "MIRROR"),
    "l4_dst_port": ("L3", "MIRROR"),
    "l4_src_port_range": ("L3", "MIRROR"),
    "l4_dst_port_range": ("L3", "MIRROR"),
    "icmp_type": ("L3", "MIRROR"),
    "icmp_code": ("L3", "MIRROR"),
    "dscp": ("L3", "MIRROR"),
    "ecn": ("L3", "MIRROR"),
    "bth_opcode": ("L3", "MIRROR"),
    "aeth_syndrome": ("L3", "MIRROR"),
    "vlan_id": ("L3", "MIRROR"),
}

# CLI option -> CONFIG_DB ACL_RULE field
OPTION_TO_FIELD = {
    "in_ports": "IN_PORTS",
    "ip_type": "IP_TYPE",
    "ip_protocol": "IP_PROTOCOL",
    "ether_type": "ETHER_TYPE",
    "tcp_flags": "TCP_FLAGS",
    "l4_src_port": "L4_SRC_PORT",
    "l4_dst_port": "L4_DST_PORT",
    "l4_src_port_range": "L4_SRC_PORT_RANGE",
    "l4_dst_port_range": "L4_DST_PORT_RANGE",
    "dscp": "DSCP",
    "ecn": "ECN",
    "bth_opcode": "BTH_OPCODE",
    "aeth_syndrome": "AETH_SYNDROME",
    "vlan_id": "VLAN_ID",
    "icmp_type": "ICMP_TYPE",
    "icmp_code": "ICMP_CODE",
}

# Match options checked in order (first configured option is reported).
ROCE_MATCH_OPTIONS = ("bth_opcode", "aeth_syndrome")
ROCE_FIELDS = tuple(OPTION_TO_FIELD[o] for o in ROCE_MATCH_OPTIONS)

CLASSIFIER_MATCH_OPTIONS = ("dscp", "ecn", "vlan_id", "in_ports")
CLASSIFIER_FIELDS = ("ETHER_TYPE", "IP_TYPE", "IP_PROTOCOL",
                     "SRC_IP", "DST_IP", "SRC_IPV6", "DST_IPV6")

# Action whitelist per table type (orchagent aclPacketActionLookup only
# accepts DROP/FORWARD/COPY for data plane tables; ACCEPT is CTRLPLANE only)
ACTION_WHITELIST = {
    "CTRLPLANE": ("ACCEPT", "DROP"),
    "L3": ("DROP", "FORWARD", "REDIRECT"),
    "MIRROR": ("MIRROR",),
}

# IP_TYPE whitelist: orchagent spellings that are also
# valid YANG enums, so entries pass both orchagent and GCU/YANG validation.
IP_TYPE_VALUES = {
    "ipv4any": "IPV4ANY",
    "arp": "ARP",
}

# IP_TYPE canonical values that pin the rule to an IP version
IP_TYPE_VERSION = {
    "IPV4ANY": "v4",
    "IPV6ANY": "v6",
}

# --ip-protocol accepts both the short aliases (tcp/udp/icmp/gre/...) and the
# acl_loader YANG names (IP_TCP/IP_UDP/IP_ICMP/...), case insensitive.
IP_PROTOCOL_ALIASES = {}
for _name, _number in AclLoader.ip_protocol_map.items():
    IP_PROTOCOL_ALIASES[_name.lower()] = _number
    if _name.startswith("IP_"):
        IP_PROTOCOL_ALIASES[_name[3:].lower()] = _number

# ICMP fields pin a rule to an IP version.
ICMP_V4_FIELDS = ("ICMP_TYPE", "ICMP_CODE")
ICMP_V6_FIELDS = ("ICMPV6_TYPE", "ICMPV6_CODE")

# TCP flag name aliases accepted by --tcp-flags ("syn,ack")
TCP_FLAG_ALIASES = {
    "fin": 0x01,
    "syn": 0x02,
    "rst": 0x04,
    "psh": 0x08,
    "ack": 0x10,
    "urg": 0x20,
    "ece": 0x40,
    "cwr": 0x80,
}

# How long to wait for orchagent to report the programming result in
# STATE_DB before rolling back (seconds)
VERIFY_TIMEOUT_SECS = 10
VERIFY_POLL_INTERVAL_SECS = 0.5


class AclCliBackendError(Exception):
    """
    Backend error carrying the process exit code for the CLI.
    """

    def __init__(self, message, exit_code=EXIT_GENERAL_ERROR):
        super(AclCliBackendError, self).__init__(message)
        self.message = message
        self.exit_code = exit_code


# ---------------------------------------------------------------------------
# Pure normalization helpers
# ---------------------------------------------------------------------------

def normalize_ether_type(value):
    """
    Normalize --ether-type to lowercase 4-digit hex ("0x0800").  Accepts
    aliases (ipv4/ip, arp, vlan, lldp, mpls, roce), ETHERTYPE_* names,
    hex and decimal; values below 1536 are rejected.
    """
    text = str(value).strip()
    lowered = text.lower()

    alias = {
        "ip": "ETHERTYPE_IPV4",
        "ipv4": "ETHERTYPE_IPV4",
        "arp": "ETHERTYPE_ARP",
        "vlan": "ETHERTYPE_VLAN",
        "lldp": "ETHERTYPE_LLDP",
        "mpls": "ETHERTYPE_MPLS",
        "roce": "ETHERTYPE_ROCE",
    }
    if lowered in alias:
        return "0x%04x" % AclLoader.ethertype_map[alias[lowered]]
    if text.upper() in AclLoader.ethertype_map:
        return "0x%04x" % AclLoader.ethertype_map[text.upper()]

    try:
        number = int(text, 16) if lowered.startswith("0x") else int(text)
    except ValueError:
        raise AclCliBackendError("invalid --ether-type value '{}'".format(text))

    if number < 1536:
        raise AclCliBackendError(
            "invalid --ether-type value '{}': value is below 1536 and is not a valid EtherType".format(text))
    if number > 0xFFFF:
        raise AclCliBackendError(
            "invalid --ether-type value '{}': value is above 0xffff".format(text))

    return "0x%04x" % number


def _parse_decimal_or_hex(text):
    """Parse an integer in decimal or 0x hex."""
    if text.lower().startswith("0x"):
        return int(text, 16)
    return int(text)


def normalize_ip_protocol(value):
    """
    Normalize --ip-protocol: numeric 1-143 or an ip_protocol_map alias
    (ip_tcp, ip_udp, ...).  Returns the canonical decimal string.
    """
    text = str(value).strip()
    lowered = text.lower()
    if lowered in IP_PROTOCOL_ALIASES:
        number = IP_PROTOCOL_ALIASES[lowered]
    else:
        try:
            number = _parse_decimal_or_hex(text)
        except ValueError:
            raise AclCliBackendError(
                "invalid --ip-protocol value '{}': use a protocol number (1-143) or an alias such as tcp/udp/icmp".format(text))
    if not 1 <= number <= 143:
        raise AclCliBackendError(
            "invalid --ip-protocol value '{}': protocol number must be in range 1-143".format(text))
    return str(number)


def normalize_ip_type(value):
    """
    Normalize --ip-type against the whitelist.  Input is case insensitive;
    the canonical orchagent/YANG spelling is stored.
    """
    text = str(value).strip()
    canonical = IP_TYPE_VALUES.get(text.lower())
    if canonical is None:
        raise AclCliBackendError(
            "invalid --ip-type value '{}': supported values are {}".format(
                text, ", ".join(sorted(IP_TYPE_VALUES.keys()))))
    return canonical


def _parse_flag_token(token):
    """
    Parse a single TCP flag token: a name (syn) or a number (0x02, 2).
    """
    text = str(token).strip()
    lowered = text.lower()
    if lowered in TCP_FLAG_ALIASES:
        return TCP_FLAG_ALIASES[lowered]
    try:
        number = int(text, 16) if lowered.startswith("0x") else int(text)
    except ValueError:
        raise AclCliBackendError("invalid --tcp-flags value '{}'".format(text))
    if not 0 <= number <= 0xFF:
        raise AclCliBackendError(
            "invalid --tcp-flags value '{}': flag bits must be in range 0x00-0xff".format(text))
    return number


def normalize_tcp_flags(value):
    """
    Normalize --tcp-flags to the CONFIG_DB form "0x<data>/0x<mask>".

    Accepted inputs: "0x02/0x02", "syn", "syn,ack", "0x2".  Alias lists and
    bare values use data == mask.
    """
    text = str(value).strip()
    if "/" in text:
        data_part, mask_part = text.split("/", 1)
        data = _parse_flag_token(data_part)
        mask = _parse_flag_token(mask_part)
    else:
        if "," in text:
            tokens = [t for t in text.split(",") if t.strip()]
            if not tokens:
                raise AclCliBackendError("invalid --tcp-flags value '{}'".format(text))
            data = 0
            for token in tokens:
                data |= _parse_flag_token(token)
            mask = data
        else:
            data = _parse_flag_token(text)
            mask = data
    return "0x%02x/0x%02x" % (data, mask)


def normalize_dscp(value):
    """
    Normalize --dscp: 0-63 in decimal or 0x hex, optionally "value/mask"
    with mask 0-63.  A "value/mask" pair is written as configured; a
    bare value is stored in decimal.
    """
    text = str(value).strip()
    if "/" in text:
        value_part, mask_part = text.split("/", 1)
        try:
            number = _parse_decimal_or_hex(value_part.strip())
            mask = _parse_decimal_or_hex(mask_part.strip())
        except ValueError:
            raise AclCliBackendError("invalid --dscp value '{}'".format(text))
        if not (0 <= number <= 63) or not (0 <= mask <= 63):
            raise AclCliBackendError(
                "invalid --dscp value '{}': value and mask must be in range 0-63".format(text))
        return str(text)
    try:
        number = _parse_decimal_or_hex(text)
    except ValueError:
        raise AclCliBackendError("invalid --dscp value '{}'".format(text))
    if not 0 <= number <= 63:
        raise AclCliBackendError(
            "invalid --dscp value '{}': DSCP value must be in range 0-63".format(text))
    return str(number)


def normalize_ecn(value):
    """
    Normalize --ecn: a single ECN codepoint 0-3 (RFC 3168), decimal or 0x hex.
    """
    text = str(value).strip()
    try:
        number = _parse_decimal_or_hex(text)
    except ValueError:
        raise AclCliBackendError("invalid --ecn value '{}'".format(text))
    if not 0 <= number <= 3:
        raise AclCliBackendError(
            "invalid --ecn value '{}': ECN value must be in range 0-3".format(text))
    return str(number)


def normalize_slash_u8(value, option_name):
    """
    Normalize a "<data>/<mask>" uint8 pair (BTH_OPCODE / AETH_SYNDROME) to
    "0xNN/0xNN", the only form the YANG pattern accepts (sonic-acl.yang.j2:402/:409).
    A bare value defaults to mask 0xff; orchagent requires "<data>/<mask>".
    """
    text = str(value).strip()
    parts = text.split("/")
    if len(parts) > 2:
        raise AclCliBackendError(
            "invalid {} value '{}': expected format <data>/<mask>".format(option_name, text))
    if len(parts) == 1:
        # Bare value: supply the default mask 0xff (exact match).
        parts = [parts[0], "0xff"]
    numbers = []
    for part in parts:
        try:
            number = int(part.strip(), 16) if part.strip().lower().startswith("0x") \
                else int(part.strip())
        except ValueError:
            raise AclCliBackendError("invalid {} value '{}'".format(option_name, text))
        if not 0 <= number <= 255:
            raise AclCliBackendError(
                "invalid {} value '{}': value and mask must be in range 0-255".format(
                    option_name, text))
        numbers.append(number)
    return "0x%02x/0x%02x" % (numbers[0], numbers[1])


def normalize_bth_opcode(value):
    """
    Normalize --bth-opcode (RoCEv2 BTH opcode) as <data>/<mask> uint8.
    """
    return normalize_slash_u8(value, "--bth-opcode")


def normalize_aeth_syndrome(value):
    """
    Normalize --aeth-syndrome (RoCEv2 AETH syndrome) as <data>/<mask> uint8.
    """
    return normalize_slash_u8(value, "--aeth-syndrome")


def normalize_port(value):
    """
    Normalize a single L4 port value (1-65535), decimal or 0x hex.
    """
    text = str(value).strip()
    try:
        number = _parse_decimal_or_hex(text)
    except ValueError:
        raise AclCliBackendError("invalid L4 port value '{}'".format(text))
    if not 1 <= number <= 65535:
        raise AclCliBackendError(
            "invalid L4 port value '{}': port must be in range 1-65535".format(text))
    return str(number)


def normalize_port_range(value):
    """
    Normalize an L4 port range "N-M" with 1 <= N <= M <= 65535, decimal or
    0x hex on each side.
    """
    text = str(value).strip()
    match = re.match(r"^(0[xX][0-9a-fA-F]+|\d+)\s*-\s*(0[xX][0-9a-fA-F]+|\d+)$", text)
    if not match:
        raise AclCliBackendError(
            "invalid L4 port range '{}': expected format N-M".format(text))
    try:
        low = _parse_decimal_or_hex(match.group(1))
        high = _parse_decimal_or_hex(match.group(2))
    except ValueError:
        raise AclCliBackendError(
            "invalid L4 port range '{}': expected format N-M".format(text))
    if not (1 <= low <= 65535) or not (1 <= high <= 65535) or low > high:
        raise AclCliBackendError(
            "invalid L4 port range '{}': ports must be in range 1-65535 and N must not exceed M".format(text))
    return "{}-{}".format(low, high)


def normalize_icmp_value(value, option_name="--icmp"):
    """
    Normalize an ICMP type/code value (0-255), decimal or 0x hex.
    """
    text = str(value).strip()
    try:
        number = _parse_decimal_or_hex(text)
    except ValueError:
        raise AclCliBackendError("invalid {} value '{}'".format(option_name, text))
    if not 0 <= number <= 255:
        raise AclCliBackendError(
            "invalid {} value '{}': value must be in range 0-255".format(option_name, text))
    return str(number)


def normalize_vlan(value):
    """
    Normalize --vlan-id (1-4094), decimal or 0x hex.
    """
    text = str(value).strip()
    try:
        number = _parse_decimal_or_hex(text)
    except ValueError:
        raise AclCliBackendError("invalid --vlan-id value '{}'".format(text))
    if not 1 <= number <= 4094:
        raise AclCliBackendError(
            "invalid --vlan-id value '{}': VLAN id must be in range 1-4094".format(text))
    return str(number)


def normalize_in_ports(value):
    """
    Normalize --in-ports (a comma separated string or a list) to the
    CONFIG_DB comma separated representation.
    """
    if isinstance(value, (list, tuple)):
        ports = [str(port).strip() for port in value]
    else:
        ports = [port.strip() for port in str(value).split(",")]
    if not ports or any(not port for port in ports):
        raise AclCliBackendError("invalid --in-ports value '{}'".format(value))
    return ",".join(ports)


def validate_in_ports(configdb, value):
    """
    Validate --in-ports against CONFIG_DB: every port must exist.
    Physical ports come from the PORT table and LAGs from PORTCHANNEL
    (SAI ACL in-ports accept both).  Returns the normalized comma
    separated IN_PORTS value.
    """
    ports = normalize_in_ports(value).split(",")
    known_ports = set((configdb.get_table("PORT") or {}).keys())
    known_ports |= set((configdb.get_table("PORTCHANNEL") or {}).keys())
    unknown = [port for port in ports if port not in known_ports]
    if unknown:
        raise AclCliBackendError(
            "invalid --in-ports value '{}': port(s) {} do not exist "
            "(check the PORT/PORTCHANNEL tables)".format(value, ",".join(unknown)))
    return ",".join(ports)


def _normalize_ip_network(value, option_name):
    """
    Validate an IP address/CIDR option and return (field_suffix, text) where
    field_suffix is "IP" for IPv4 and "IPV6" for IPv6.  The user provided
    text is preserved (both bare addresses and CIDR are accepted).
    """
    text = str(value).strip()
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise AclCliBackendError(
            "invalid --{} value '{}': expected an IP address or CIDR".format(option_name, text))
    return ("IP" if network.version == 4 else "IPV6"), text


# ---------------------------------------------------------------------------
# IP version conflict detection
# ---------------------------------------------------------------------------

def _match_field_version(field, value):
    """
    Return "v4", "v6" or None for a single match field value.
    """
    if field in ("SRC_IP", "DST_IP") or field in ICMP_V4_FIELDS:
        return "v4"
    if field in ("SRC_IPV6", "DST_IPV6") or field in ICMP_V6_FIELDS:
        return "v6"
    if field == "IP_TYPE":
        # ARP is IPv4-only in YANG.
        upper = str(value).upper()
        if upper == "ARP":
            return "v4"
        return IP_TYPE_VERSION.get(upper)
    if field == "ETHER_TYPE":
        try:
            number = int(str(value), 16)
        except ValueError:
            return None
        if number == 0x0800:
            return "v4"
        if number == 0x86DD:
            return "v6"
        return None
    if field == "IP_PROTOCOL":
        try:
            number = int(str(value))
        except ValueError:
            return None
        if number == 1:
            return "v4"
        if number == 58:
            return "v6"
    return None


def check_rule_ip_version(fields):
    """
    Ensure one rule does not mix IPv4 and IPv6 match fields.

    Raises an error with exit code 3 ("ip version mixed in one rule").
    Returns the set of pinned versions (subset of {"v4"} / {"v6"} / empty).
    """
    versions = set()
    for field, value in fields.items():
        marker = _match_field_version(field, value)
        if marker:
            versions.add(marker)
    if "v4" in versions and "v6" in versions:
        raise AclCliBackendError(
            "ip version mixed in one rule: rule '{}' contains both IPv4 and IPv6 match fields".format(
                fields.get("__rule_name__", "")),
            EXIT_IP_VERSION_MIXED)
    return versions


def check_table_ip_version(existing_rules, new_versions):
    """
    CTRLPLANE only: all rules in a table must share one IP version, as
    caclmgrd derives one iptables/ip6tables ruleset per table.  Raises
    exit code 3 if mixed (existing_rules + new_versions).
    """
    versions = set(new_versions)
    for fields in existing_rules:
        for field, value in fields.items():
            marker = _match_field_version(field, value)
            if marker:
                versions.add(marker)
    if "v4" in versions and "v6" in versions:
        raise AclCliBackendError(
            "ip version mixed in table: table contains rules of different IP versions",
            EXIT_IP_VERSION_MIXED)


# ---------------------------------------------------------------------------
# Field/action validation
# ---------------------------------------------------------------------------

def validate_table(table_type, stage, services, ports):
    """
    Validate "config acl add table" parameters (no DB access).
    Returns (table_type, services_list, notes).
    """
    table_type = str(table_type).upper()
    if table_type not in SUPPORTED_TABLE_TYPES:
        raise AclCliBackendError(
            "unsupported table type '{}': supported types are {}".format(
                table_type, ", ".join(SUPPORTED_TABLE_TYPES)))

    notes = []
    services_list = []
    if table_type == "CTRLPLANE":
        if str(stage).lower() != "ingress":
            raise AclCliBackendError(
                "CTRLPLANE tables only support the ingress stage (caclmgrd implements iptables INPUT/FORWARD rules)")
        if ports:
            notes.append("ports are ignored for CTRLPLANE tables: rules are enforced by caclmgrd in iptables, not by orchagent")
        if not services:
            raise AclCliBackendError(
                "CTRLPLANE tables require --services (e.g. --services SSH)")
        services_list = [s.strip().upper() for s in str(services).split(",") if s.strip()]
        for service in services_list:
            if service not in CTRLPLANE_SERVICES:
                raise AclCliBackendError(
                    "invalid service '{}': supported services are {}".format(
                        service, ", ".join(CTRLPLANE_SERVICES)))
    else:
        if services:
            notes.append("--services is ignored for {} tables".format(table_type))

    return table_type, (services_list or None), notes


def _rule_has_v4_address(fields):
    """Whether a mapped rule contains IPv4 address fields."""
    return any(field in fields for field in ("SRC_IP", "DST_IP"))


def _rule_has_v6_address(fields):
    """Whether a mapped rule contains IPv6 address fields."""
    return any(field in fields for field in ("SRC_IPV6", "DST_IPV6"))


def _rule_pins_ipv4(fields):
    """Whether the rule pins IPv4 (ip-type, ether-type 0x0800 or a v4 address)."""
    if IP_TYPE_VERSION.get(str(fields.get("IP_TYPE", "")).upper()) == "v4":
        return True
    if _rule_has_v4_address(fields):
        return True
    ether_type = fields.get("ETHER_TYPE")
    if ether_type:
        try:
            if int(ether_type, 16) == 0x0800:
                return True
        except ValueError:
            pass
    return False


def validate_rule(table_type, table_entry, action, match_options):
    """
    Validate "config acl add rule" parameters (no DB access): action whitelist,
    option/type matrix (incl. CTRLPLANE subset, ICMPv6 mapping, L3 IPv4-only)
    and cross-field checks.  Returns the normalized match fields dict.
    """
    table_type = str(table_type).upper()
    action = str(action).upper()

    if table_type not in ACTION_WHITELIST:
        raise AclCliBackendError(
            "unsupported table type '{}': supported types are {}".format(
                table_type, ", ".join(SUPPORTED_TABLE_TYPES)))
    if action not in ACTION_WHITELIST[table_type]:
        raise AclCliBackendError(
            "action '{}' is not supported for {} tables: supported actions are {}".format(
                action, table_type, ", ".join(ACTION_WHITELIST[table_type])))

    redirect_target = match_options.get("redirect_target")
    mirror_session = match_options.get("mirror_ingress_action")
    if action == "REDIRECT" and not redirect_target:
        raise AclCliBackendError("--redirect-target is required for the REDIRECT action")
    if action != "REDIRECT" and redirect_target:
        raise AclCliBackendError("--redirect-target is only valid for the REDIRECT action")
    if action == "MIRROR" and not mirror_session:
        raise AclCliBackendError("--mirror-ingress-action is required for the MIRROR action")
    if action != "MIRROR" and mirror_session:
        raise AclCliBackendError("--mirror-ingress-action is only valid for the MIRROR action")
    if action == "MIRROR" and str(table_entry.get("stage", "ingress")).lower() == "egress":
        raise AclCliBackendError(
            "MIRROR action is not supported on egress tables: "
            "ingress mirroring only (MIRROR_INGRESS_ACTION)")

    fields = {}

    if match_options.get("src_ip"):
        suffix, text = _normalize_ip_network(match_options["src_ip"], "src-ip")
        fields["SRC_" + suffix] = text
    if match_options.get("dst_ip"):
        suffix, text = _normalize_ip_network(match_options["dst_ip"], "dst-ip")
        fields["DST_" + suffix] = text

    if table_type == "CTRLPLANE":
        # caclmgrd subset: reject options whose values would be silently
        # ignored (the service determines protocol and L4 ports).
        services = _table_services(table_entry)
        allowed = set(CTRLPLANE_MATCH_OPTIONS)
        if "EXTERNAL_CLIENT" in services:
            allowed |= set(CTRLPLANE_EXTERNAL_MATCH_OPTIONS)
        for option, value in match_options.items():
            if value is None or option in ("redirect_target", "mirror_ingress_action"):
                continue
            if option not in allowed:
                raise AclCliBackendError(
                    "option --{} is not supported for CTRLPLANE tables (caclmgrd subset)".format(
                        option.replace("_", "-")))
            if option == "tcp_flags":
                fields["TCP_FLAGS"] = normalize_tcp_flags(value)
            elif option == "l4_dst_port":
                fields["L4_DST_PORT"] = normalize_port(value)
            elif option == "l4_dst_port_range":
                fields["L4_DST_PORT_RANGE"] = normalize_port_range(value)
        if match_options.get("in_ports"):
            fields["IN_PORTS"] = normalize_in_ports(match_options["in_ports"])
    else:
        for option, allowed_types in MATCH_OPTION_MATRIX.items():
            value = match_options.get(option)
            if value is None or option in ("redirect_target", "mirror_ingress_action",
                                           "src_ip", "dst_ip"):
                continue
            if table_type not in allowed_types:
                raise AclCliBackendError(
                    "option --{} is not supported for {} tables".format(
                        option.replace("_", "-"), table_type))
            if option == "in_ports":
                fields["IN_PORTS"] = normalize_in_ports(value)
            elif option == "ether_type":
                fields["ETHER_TYPE"] = normalize_ether_type(value)
            elif option == "ip_protocol":
                fields["IP_PROTOCOL"] = normalize_ip_protocol(value)
            elif option == "ip_type":
                fields["IP_TYPE"] = normalize_ip_type(value)
            elif option == "tcp_flags":
                fields["TCP_FLAGS"] = normalize_tcp_flags(value)
            elif option == "dscp":
                fields["DSCP"] = normalize_dscp(value)
            elif option == "ecn":
                fields["ECN"] = normalize_ecn(value)
            elif option == "bth_opcode":
                fields["BTH_OPCODE"] = normalize_bth_opcode(value)
            elif option == "aeth_syndrome":
                fields["AETH_SYNDROME"] = normalize_aeth_syndrome(value)
            elif option == "vlan_id":
                fields["VLAN_ID"] = normalize_vlan(value)
            elif option == "icmp_type":
                fields["ICMP_TYPE"] = normalize_icmp_value(value, "--icmp-type")
            elif option == "icmp_code":
                fields["ICMP_CODE"] = normalize_icmp_value(value, "--icmp-code")
            elif option.endswith("_range"):
                fields[OPTION_TO_FIELD[option]] = normalize_port_range(value)
            else:
                fields[OPTION_TO_FIELD[option]] = normalize_port(value)

        # BTH/AETH need a RoCEv2 classifier (UDP dst port 4791).
        if not fields.keys().isdisjoint(ROCE_FIELDS) \
                and match_options.get("l4_dst_port") is None:
            for option in ROCE_MATCH_OPTIONS:
                if OPTION_TO_FIELD[option] in fields:
                    raise AclCliBackendError(
                        "--{} requires --l4-dst-port "
                        "(RoCEv2 traffic rides UDP dst port 4791)".format(option))

        # DSCP/ECN/VLAN_ID/IN_PORTS need a frame/protocol classifier.
        if fields.keys().isdisjoint(CLASSIFIER_FIELDS):
            for option in CLASSIFIER_MATCH_OPTIONS:
                if OPTION_TO_FIELD[option] in fields:
                    raise AclCliBackendError(
                        "--{} requires --ether-type or --ip-type or "
                        "--ip-protocol or --src-ip or --dst-ip".format(option))

    # L3 tables are IPv4 only.
    if table_type == "L3":
        offending = [field for field in fields if field.endswith("IPV6")]
        if "IP_TYPE" in fields and IP_TYPE_VERSION.get(fields["IP_TYPE"].upper()) == "v6":
            offending.append("IP_TYPE")
        if "ETHER_TYPE" in fields:
            try:
                if int(fields["ETHER_TYPE"], 16) == 0x86DD:
                    offending.append("ETHER_TYPE")
            except ValueError:
                pass
        if fields.get("IP_PROTOCOL") == "58":
            offending.append("IP_PROTOCOL")
        if offending:
            raise AclCliBackendError(
                "L3 tables only support IPv4; IPv6 field(s) {} are not allowed".format(
                    ", ".join(sorted(offending))))

    # Cross-field checks.  TCP_FLAGS without protocol is allowed on CTRLPLANE
    # (implied by services); L4 port RANGES are exempt (MIRROR-only match),
    # exact L4 ports require tcp/udp.
    protocol = fields.get("IP_PROTOCOL")
    has_l4_exact = "L4_SRC_PORT" in fields or "L4_DST_PORT" in fields
    has_l4_range = ("L4_SRC_PORT_RANGE" in fields
                    or "L4_DST_PORT_RANGE" in fields)
    if table_type != "CTRLPLANE" and has_l4_exact \
            and protocol is not None and protocol not in ("6", "17"):
        # An explicit protocol must be a transport one for L4 ports.
        raise AclCliBackendError(
            "L4 port matches require --ip-protocol 6 (tcp) or 17 (udp)")
    # L4 port matches read the L4 header: require protocol or IPv4 pin.
    if table_type != "CTRLPLANE" and (has_l4_exact or has_l4_range) \
            and protocol is None and not _rule_pins_ipv4(fields):
        raise AclCliBackendError(
            "L4 port matches require --ip-protocol 6 (tcp) or 17 (udp), "
            "--ip-type ipv4any, or --ether-type 0x0800 (ip)")
    if "TCP_FLAGS" in fields and protocol is not None and protocol != "6":
        raise AclCliBackendError("--tcp-flags requires --ip-protocol 6 (tcp)")
    icmp_present = any(field in fields for field in ICMP_V4_FIELDS + ICMP_V6_FIELDS)
    if icmp_present and protocol is not None and protocol not in ("1", "58"):
        raise AclCliBackendError(
            "--icmp-type/--icmp-code require --ip-protocol 1 (icmp) or 58 (icmpv6)")

    # ICMPv6 fields: protocol 58, or an IPv6 address with no explicit protocol.
    if protocol == "58" or (protocol is None and _rule_has_v6_address(fields)):
        for field in ICMP_V4_FIELDS:
            if field in fields:
                fields["ICMPV6_" + field[len("ICMP_"):]] = fields.pop(field)

    if action == "REDIRECT":
        fields[AclAction.REDIRECT] = redirect_target
    elif action == "MIRROR":
        fields[AclAction.MIRROR_INGRESS] = mirror_session

    # No IPv4/IPv6 mixing in one rule; run after mapping since src/dst/icmp
    # route to v4/v6 fields by address family.
    check_rule_ip_version(dict(fields, __rule_name__=""))

    return fields


# ---------------------------------------------------------------------------
# Management session lockout protection
# ---------------------------------------------------------------------------

def get_mgmt_session_ip():
    """
    Best effort detection of the source IP of the current management SSH
    session (first field of the SSH_CONNECTION environment variable).
    Returns None when it cannot be determined.
    """
    connection = os.environ.get("SSH_CONNECTION")
    if connection:
        parts = connection.split()
        if parts:
            return parts[0]
    return None


def check_ctrlplane_effective(final_rules, session_ip):
    """
    Whether the management session (session_ip, may be None) is still
    permitted by the CTRLPLANE ruleset AFTER a change.
    final_rules are pre-filtered by check_lockout to same-service CTRLPLANE
    tables, as caclmgrd merges them into one per-service iptables ruleset.
    Returns (allowed, reason).
    """
    if session_ip is None:
        return True, "management session source IP could not be determined (no SSH_CONNECTION)"

    try:
        session_address = ipaddress.ip_address(session_ip)
    except ValueError:
        return True, ("management session source IP '{}' could not be parsed; "
                      "evaluate the CTRLPLANE rules manually".format(session_ip))
    session_version = session_address.version

    candidates = []
    for fields in final_rules:
        # IN_PORTS/TCP_FLAGS rules cannot be evaluated here; skip them.
        if fields.get("IN_PORTS") or fields.get("TCP_FLAGS"):
            continue
        # A rule pinned to the other IP version cannot match this session.
        rule_versions = set()
        for field in ("SRC_IP", "DST_IP") + ICMP_V4_FIELDS:
            if field in fields:
                rule_versions.add(4)
        for field in ("SRC_IPV6", "DST_IPV6") + ICMP_V6_FIELDS:
            if field in fields:
                rule_versions.add(6)
        if rule_versions and session_version not in rule_versions:
            continue
        candidates.append(fields)

    if not final_rules:
        # No rule left: caclmgrd tears down the ruleset and the service
        # default policy applies; require confirmation.
        return False, ("no CTRLPLANE rule would remain for this service after the change; "
                       "verify that the service default policy still permits the management "
                       "session source IP {}".format(session_ip))
    if not candidates:
        return True, "no CTRLPLANE rules of the session IP version constrain the management session"

    # caclmgrd sorts the rules of a table by the PRIORITY string in
    # descending order (caclmgrd.py:933); mimic that exact order here.
    candidates.sort(key=lambda fields: str(fields.get("PRIORITY", "")), reverse=True)

    for fields in candidates:
        src = (fields.get("SRC_IPV6") if session_version == 6 else None) or \
              (fields.get("SRC_IP") if session_version == 4 else None) or \
              fields.get("SRC_IP") or fields.get("SRC_IPV6")
        action = fields.get(AclAction.PACKET, "")
        if not src:
            # A rule without a source match (e.g. a plain DROP-all rule)
            # matches every source including the management session
            allowed = str(action).upper() == "ACCEPT"
            return allowed, "rule '{}' (priority {}, {}) matches every source (no SRC match)".format(
                fields.get("__rule_name__", "<unknown>"), fields.get("PRIORITY", "?"), action)
        try:
            network = ipaddress.ip_network(src, strict=False)
        except ValueError:
            # Treat unparsable sources as non matching and keep looking
            continue
        if session_address in network:
            action = fields.get(AclAction.PACKET, "")
            allowed = str(action).upper() == "ACCEPT"
            return allowed, "rule '{}' (priority {}, {}, source {}) matches the session source IP".format(
                fields.get("__rule_name__", "<unknown>"), fields.get("PRIORITY", "?"), action, src)

    # No rule matched the session source IP: with rules present caclmgrd
    # still appends the deny-all rule, so new sessions would be dropped.
    return False, "no CTRLPLANE rule permits the management session source IP {}".format(session_ip)


def check_ctrlplane_table_effective(final_table_rules):
    """
    Warn (without blocking) when a CTRLPLANE table ends up without any rule
    carrying SRC_IP/SRC_IPV6/DST_IP/DST_IPV6.  caclmgrd derives the table IP
    version from the first such rule and skips the entire table otherwise
    (caclmgrd:867-903).
    """
    for fields in final_table_rules.values() if isinstance(final_table_rules, dict) else final_table_rules:
        if any(field in fields for field in ("SRC_IP", "SRC_IPV6", "DST_IP", "DST_IPV6")):
            return True
    click.echo(
        "Warning: this CTRLPLANE table has no rule with SRC_IP/SRC_IPV6/DST_IP/DST_IPV6; "
        "caclmgrd cannot determine the IP version and will skip the whole table "
        "(no iptables rules will be generated).",
        err=True)
    return False


def _table_services(table_entry):
    """
    Parse the CONFIG_DB ACL_TABLE services field into a set of upper-case
    service names.  add_acl_table stores a JSON list (the production
    form); the comma separated string form is accepted too (hand-edited
    or imported configs).
    """
    services = table_entry.get("services") or []
    if isinstance(services, str):
        services = services.split(",")
    return {str(service).strip().upper()
            for service in services
            if str(service).strip()}


def check_lockout(configdb, changed_table, final_table_rules):
    """
    Warn/confirm when a CTRLPLANE change would leave the management session
    without an ACCEPT rule.  final_table_rules is
    {rule_key: fields} for the changed table AFTER the change; rules from
    same-service CTRLPLANE tables are merged in.  Returns True to proceed.
    """
    table_entry = configdb.get_entry(ACL_TABLE, changed_table) or {}
    if str(table_entry.get("type", "")).upper() != "CTRLPLANE":
        return True

    # caclmgrd builds one ruleset per service (caclmgrd.py:852-1012); only
    # same-service tables contribute, so an SNMP DROP-all cannot flag an SSH
    # change as a lockout.
    changed_services = _table_services(table_entry)
    final_rules = []
    for (table_name, _), fields in (configdb.get_table(ACL_RULE) or {}).items():
        if table_name == changed_table:
            continue
        entry = configdb.get_entry(ACL_TABLE, table_name) or {}
        if str(entry.get("type", "")).upper() != "CTRLPLANE":
            continue
        services = _table_services(entry)
        # Empty changed_services should not occur (validate_table requires
        # services); the guard then conservatively merges every CTRLPLANE table.
        if changed_services and not (services & changed_services):
            continue
        final_rules.append(fields)
    final_rules.extend(final_table_rules.values())

    allowed, reason = check_ctrlplane_effective(final_rules, get_mgmt_session_ip())
    if allowed:
        return True

    click.echo("", err=True)
    click.echo("WARNING: this change will DROP new management sessions to this device!", err=True)
    click.echo("WARNING: {}".format(reason), err=True)
    click.echo("WARNING: existing established sessions may survive (iptables ESTABLISHED,RELATED rule), "
                "but you will NOT be able to open a new SSH session.", err=True)
    if get_mgmt_session_ip() is None:
        click.echo("WARNING: the management session source IP could not be detected; "
                    "evaluate the rules above manually.", err=True)
    if not click.confirm("Proceed anyway?", default=False):
        raise AclCliBackendError("aborted: management session lockout protection triggered", EXIT_GENERAL_ERROR)
    return True


# ---------------------------------------------------------------------------
# CONFIG_DB application with verification and rollback
# ---------------------------------------------------------------------------

def _connect_statedb(namespace=None):
    """
    Open a STATE_DB connector, optionally scoped to a namespace.
    """
    if namespace:
        statedb = SonicV2Connector(namespace=namespace)
    else:
        statedb = SonicV2Connector(host="127.0.0.1")
    statedb.connect(statedb.STATE_DB)
    return statedb


def _state_db_key(table, key):
    """
    STATE_DB key for an ACL_TABLE or ACL_RULE entry.
    """
    if table == ACL_TABLE:
        return "{}|{}".format(STATE_ACL_TABLE, key)
    return "{}|{}".format(STATE_ACL_RULE, key)


def _restore_entry(configdb, table, key, old_fields):
    """
    Restore a snapshotted entry during rollback.  An empty/None snapshot
    means it did not exist before: DELETE it (an empty hash would leave a
    residue entry and upset orchagent).
    """
    if old_fields:
        configdb.set_entry(table, key, old_fields)
    else:
        configdb.set_entry(table, key, None)


def apply_to_hw(configdb, namespace, ops, skip_verify=False, control_plane=False):
    """
    Write CONFIG_DB ops [(table, key, fields_or_None), ...] with verification
    and rollback; None fields delete the entry.
    control_plane entries are confirmed by the write only (caclmgrd applies
    them async).  On verification failure all keys are restored.
    """
    snapshot = {}
    for table, key, _ in ops:
        snapshot[(table, key)] = configdb.get_entry(table, key)

    try:
        for table, key, fields in ops:
            configdb.set_entry(table, key, fields)
    except Exception as err:
        for (table, key), old_fields in snapshot.items():
            _restore_entry(configdb, table, key, old_fields)
        raise AclCliBackendError("failed to write CONFIG_DB: {}".format(err))

    if control_plane:
        return
    if skip_verify:
        return

    try:
        unconfirmed_deletes = _verify_data_plane(ops, namespace)
    except Exception:
        # Only write failures roll back; deletion confirmation is best-effort
        # and never rolls back (would resurrect rules the user removed).
        for (table, key), old_fields in snapshot.items():
            _restore_entry(configdb, table, key, old_fields)
        raise

    for table, key in unconfirmed_deletes:
        click.echo(
            "Warning: STATE_DB still shows {}:'{}' after {} seconds; the deletion may still be "
            "propagating (orchagent processes CONFIG_DB changes asynchronously). "
            "Use 'show acl' to confirm.".format(table, key, VERIFY_TIMEOUT_SECS), err=True)


def _verify_data_plane(ops, namespace):
    """
    Poll STATE_DB for orchagent results: ACTIVE status for writes, absence
    for deletions.  Write failures (INACTIVE/timeout) raise so the caller
    rolls back; deletion timeouts are best-effort and returned as a list of
    unconfirmed (table, key) instead, to avoid resurrecting removed rules.
    """
    statedb = _connect_statedb(namespace)
    pending_writes = [op for op in ops if op[2] is not None]
    pending_deletes = [op for op in ops if op[2] is None]
    deadline = time.time() + VERIFY_TIMEOUT_SECS

    while (pending_writes or pending_deletes) and time.time() < deadline:
        for op in list(pending_writes):
            table, key, _ = op
            info = statedb.get_all(STATE_DB, _state_db_key(table, key)) or {}
            # orchagent spells the status "Active"/"Inactive";
            # compare case-insensitively so both spellings are recognized.
            status = str(info.get("status") or "").upper()
            if status == "ACTIVE":
                pending_writes.remove(op)
            elif status == "INACTIVE":
                raise AclCliBackendError(
                    "orchagent reported status INACTIVE for {} '{}' "
                    "(the rule may use fields or actions not supported by the platform)".format(
                        table, key))
        for op in list(pending_deletes):
            table, key, _ = op
            info = statedb.get_all(STATE_DB, _state_db_key(table, key)) or {}
            if not info:
                pending_deletes.remove(op)
        if pending_writes or pending_deletes:
            time.sleep(VERIFY_POLL_INTERVAL_SECS)

    if pending_writes:
        names = ", ".join("{}:'{}'".format(table, key) for table, key, _ in pending_writes)
        raise AclCliBackendError(
            "timed out waiting for STATE_DB status after {} seconds for: {} "
            "(use --skip-verify to bypass this check)".format(VERIFY_TIMEOUT_SECS, names))

    return [(table, key) for table, key, _ in pending_deletes]


# ---------------------------------------------------------------------------
# High level operations used by config/main.py
# ---------------------------------------------------------------------------

def _priority_value(priority):
    """
    Validate and return the rule priority as an int (0-65535).
    """
    try:
        number = int(str(priority))
    except ValueError:
        raise AclCliBackendError("invalid priority '{}': priority must be an integer".format(priority))
    if not MIN_PRIORITY <= number <= MAX_PRIORITY:
        raise AclCliBackendError(
            "invalid priority '{}': priority must be in range {}-{}".format(
                priority, MIN_PRIORITY, MAX_PRIORITY))
    return number


def add_acl_table(configdb, namespace, table_name, table_type, policy_desc, stage, services,
                  ports, ignored_ports=None, skip_verify=False):
    """
    Validate and create an ACL_TABLE entry.  ports is the data plane port
    list (empty = all ports).  ignored_ports is raw -p on CTRLPLANE tables,
    used only for the "ports are ignored" warning: never validated or written.
    Returns the warning notes.
    """
    # validate_table uses `ports` only to warn on mistaken CTRLPLANE ports;
    # feed it the raw ignored_ports so `ports` stays empty for CTRLPLANE.
    warning_ports = ignored_ports if ignored_ports is not None else ports
    table_type, services_list, notes = validate_table(table_type, stage, services, warning_ports)

    if configdb.get_entry(ACL_TABLE, table_name):
        raise AclCliBackendError("ACL table '{}' already exists".format(table_name))

    if not policy_desc:
        policy_desc = table_name
    # YANG policy_desc: 1..255 chars.
    if not 1 <= len(str(policy_desc)) <= 255:
        raise AclCliBackendError(
            "invalid policy description '{}': must be 1-255 characters".format(policy_desc))

    table_info = {
        "type": table_type,
        "policy_desc": policy_desc,
        "stage": str(stage).lower(),
    }

    if table_type == "CTRLPLANE":
        table_info["services"] = services_list
    else:
        # Per stage+type a port binds to one table: L3 and MIRROR may share
        # ports (one SAI group per port+stage, portsorch.cpp
        # createBindAclTableGroup), but same-type sharing is ambiguous.
        # A table with no ports field occupies all ports of its type.
        existing_tables = configdb.get_table(ACL_TABLE) or {}
        for name, entry in existing_tables.items():
            # CTRLPLANE tables do not bind ports at all (caclmgrd based)
            entry_type = str(entry.get("type", "")).upper()
            if entry_type == "CTRLPLANE":
                continue
            if str(entry.get("stage", "ingress")).lower() != str(stage).lower():
                continue
            if entry_type != table_type:
                continue
            bound_ports = entry.get("ports", [])
            if not ports or not bound_ports:
                raise AclCliBackendError(
                    "port conflict: {} table '{}' already binds ports in stage {} "
                    "(tables without an explicit port list occupy all ports)".format(
                        entry_type.lower(), name, stage))
            overlap = sorted(set(bound_ports) & set(ports))
            if overlap:
                raise AclCliBackendError(
                    "port conflict: port(s) {} already bound to {} table '{}' in stage {}".format(
                        ",".join(overlap), entry_type.lower(), name, stage))
        table_info["ports"] = list(ports) if ports else []

    apply_to_hw(configdb, namespace, [(ACL_TABLE, table_name, table_info)],
                skip_verify=skip_verify, control_plane=(table_type == "CTRLPLANE"))
    return notes


def add_acl_rule(configdb, namespace, table_name, rule_name, priority, action,
                 match_options, skip_verify=False):
    """
    Validate and create an ACL_RULE entry.
    """
    # YANG RULE_NAME: 1..255 chars.
    if rule_name is None or not str(rule_name) or len(str(rule_name)) > 255:
        raise AclCliBackendError(
            "invalid rule name '{}': must be 1-255 characters".format(rule_name))

    table_entry = configdb.get_entry(ACL_TABLE, table_name)
    if not table_entry:
        raise AclCliBackendError("ACL table '{}' does not exist".format(table_name))

    table_type = str(table_entry.get("type", "")).upper()
    if table_type not in SUPPORTED_TABLE_TYPES:
        raise AclCliBackendError(
            "table '{}' has type '{}' which is not supported by this CLI "
            "(supported types: {})".format(table_name, table_type or "unknown",
                                            ", ".join(SUPPORTED_TABLE_TYPES)))

    if action is None or not str(action).strip():
        # MIRROR tables imply the action; other types must name it explicitly.
        if table_type == "MIRROR":
            action = "MIRROR"
        else:
            raise AclCliBackendError(
                "action is required when adding rules to {} tables "
                "(action may only be omitted for MIRROR tables)".format(table_type))

    priority_number = _priority_value(priority)

    fields = validate_rule(table_type, table_entry, action, match_options)
    # Port existence for --in-ports needs the PORT/PORTCHANNEL tables from
    # CONFIG_DB, which validate_rule does not have access to.
    if match_options.get("in_ports"):
        fields["IN_PORTS"] = validate_in_ports(configdb, match_options["in_ports"])
    versions = check_rule_ip_version(dict(fields, __rule_name__=rule_name))

    # MIRROR rules require an existing mirror session
    if str(action).upper() == "MIRROR":
        session = match_options.get("mirror_ingress_action")
        if not configdb.get_entry(MIRROR_SESSION_TABLE, session):
            raise AclCliBackendError(
                "mirror session '{}' does not exist in the MIRROR_SESSION table".format(session))

    existing_rules = {}
    for (name, rule), rule_fields in (configdb.get_table(ACL_RULE) or {}).items():
        if name == table_name and rule != rule_name:
            existing_rules[(name, rule)] = rule_fields

    # Priority must be unique within the table
    for (_, rule), rule_fields in existing_rules.items():
        if str(rule_fields.get("PRIORITY", "")) == str(priority_number):
            raise AclCliBackendError(
                "priority {} is already used by rule '{}' in table '{}': priorities must be unique".format(
                    priority_number, rule, table_name))

    # CTRLPLANE tables must keep a single IP version across all rules
    if table_type == "CTRLPLANE":
        check_table_ip_version(existing_rules.values(), versions)

    full_fields = dict(fields)
    full_fields["PRIORITY"] = str(priority_number)
    action_upper = str(action).upper()
    if action_upper == "MIRROR":
        full_fields[AclAction.MIRROR_INGRESS] = match_options["mirror_ingress_action"]
    elif action_upper == "REDIRECT":
        # orchagent only uses REDIRECT_ACTION as the redirect target.
        full_fields[AclAction.REDIRECT] = match_options["redirect_target"]
    else:
        full_fields[AclAction.PACKET] = action_upper

    if table_type == "CTRLPLANE":
        final_rules = {key: dict(value) for key, value in existing_rules.items()}
        final_rules[(table_name, rule_name)] = dict(full_fields, __rule_name__=rule_name)
        check_lockout(configdb, table_name, final_rules)
        check_ctrlplane_table_effective(final_rules)

    config_key = "{}|{}".format(table_name, rule_name)
    apply_to_hw(configdb, namespace, [(ACL_RULE, config_key, full_fields)],
                skip_verify=skip_verify, control_plane=(table_type == "CTRLPLANE"))


def remove_acl_rules(configdb, namespace, table_name, rule_name=None, skip_verify=False):
    """
    Remove one rule, or every rule of a table when rule_name is omitted.
    Returns the list of removed rule names.
    """
    if not configdb.get_entry(ACL_TABLE, table_name):
        raise AclCliBackendError("ACL table '{}' does not exist".format(table_name))

    table_entry = configdb.get_entry(ACL_TABLE, table_name)
    table_type = str(table_entry.get("type", "")).upper()

    all_rules = {}
    for (name, rule), rule_fields in (configdb.get_table(ACL_RULE) or {}).items():
        if name == table_name:
            all_rules[rule] = rule_fields

    if rule_name is not None:
        if rule_name not in all_rules:
            raise AclCliBackendError(
                "ACL rule '{}' does not exist in table '{}'".format(rule_name, table_name))
        targets = [rule_name]
    else:
        if not all_rules:
            raise AclCliBackendError("table '{}' has no rules to remove".format(table_name))
        targets = list(all_rules.keys())

    # Lockout protection: removing an ACCEPT rule (or clearing a table) can
    # leave the management session behind a DROP rule.
    if table_type == "CTRLPLANE":
        remaining = {rule: fields for rule, fields in all_rules.items() if rule not in targets}
        check_lockout(configdb, table_name, remaining)
        check_ctrlplane_table_effective(remaining)

    ops = [(ACL_RULE, "{}|{}".format(table_name, rule), None) for rule in targets]
    apply_to_hw(configdb, namespace, ops, skip_verify=skip_verify,
                control_plane=(table_type == "CTRLPLANE"))
    return targets


def remove_acl_table(configdb, namespace, table_name, skip_verify=False):
    """
    Remove an ACL table together with all of its rules.  Lockout protection
    applies to CTRLPLANE tables; data plane writes are verified against
    STATE_DB and rolled back on failure.

    Returns the names of the rules that were removed with the table.
    """
    table_entry = configdb.get_entry(ACL_TABLE, table_name)
    if not table_entry:
        raise AclCliBackendError("ACL table '{}' does not exist".format(table_name))

    table_type = str(table_entry.get("type", "")).upper()
    rules = {}
    for (name, rule), fields in (configdb.get_table(ACL_RULE) or {}).items():
        if name == table_name:
            rules[rule] = fields

    if table_type == "CTRLPLANE":
        # Deleting the table removes all of its ACCEPT rules.
        check_lockout(configdb, table_name, {})

    ops = [(ACL_RULE, "{}|{}".format(table_name, rule), None) for rule in rules]
    ops.append((ACL_TABLE, table_name, None))
    apply_to_hw(configdb, namespace, ops, skip_verify=skip_verify,
                control_plane=(table_type == "CTRLPLANE"))
    return list(rules.keys())

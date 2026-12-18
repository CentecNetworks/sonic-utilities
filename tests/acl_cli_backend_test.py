"""
Unit tests for the acl_loader CLI backend (config acl add-table/add-rule/
remove-rule plumbing), see acl_loader/cli_backend.py.

Pure normalizers and validators are tested directly; DB-touching helpers run
against the mock_tables ConfigDBConnector backend.
"""
import os
import sys
from unittest import mock

import pytest

test_path = os.path.dirname(os.path.abspath(__file__))
modules_path = os.path.dirname(test_path)
sys.path.insert(0, modules_path)

from acl_loader import cli_backend
from acl_loader.cli_backend import (
    AclCliBackendError,
    EXIT_GENERAL_ERROR,
    EXIT_IP_VERSION_MIXED,
    normalize_ether_type,
    normalize_ip_protocol,
    normalize_ip_type,
    normalize_tcp_flags,
    normalize_dscp,
    normalize_ecn,
    normalize_bth_opcode,
    normalize_aeth_syndrome,
    normalize_port,
    normalize_port_range,
    normalize_icmp_value,
    normalize_vlan,
    check_rule_ip_version,
    check_table_ip_version,
    check_ctrlplane_table_effective,
    check_ctrlplane_effective,
    check_lockout,
    _table_services,
    normalize_in_ports,
    validate_in_ports,
    validate_table,
    validate_rule,
    apply_to_hw,
    add_acl_table,
    add_acl_rule,
    remove_acl_rules,
    remove_acl_table,
)
from swsscommon.swsscommon import ConfigDBConnector


@pytest.fixture
def configdb():
    """A fresh ConfigDBConnector bound to the mock redis backend."""
    db = ConfigDBConnector()
    db.connect()
    return db


class FakeStateDb:
    """Stub STATE_DB connection for data plane verify tests."""

    def __init__(self, responses, default=None):
        # responses: {state key: fields dict or None}
        self._responses = dict(responses)
        self._default = default
        self.calls = []

    def get_all(self, db, key):
        self.calls.append(key)
        return self._responses.get(key, self._default)


@pytest.fixture
def skip_verify_ok(monkeypatch):
    """Make _verify_data_plane succeed instantly for data plane writes.

    Uses the exact status string orchagent writes (aclorch.cpp: "Active")
    to prove the case-insensitive comparison handles the real spelling.
    """
    monkeypatch.setattr(cli_backend, "VERIFY_TIMEOUT_SECS", 0.2)
    monkeypatch.setattr(cli_backend, "VERIFY_POLL_INTERVAL_SECS", 0.05)
    monkeypatch.setattr(
        cli_backend, "_connect_statedb",
        lambda namespace=None: FakeStateDb({}, default={"status": "Active"}))


# ---------------------------------------------------------------------------
# Pure normalizers
# ---------------------------------------------------------------------------

class TestNormalizeEtherType(object):
    def test_aliases(self):
        assert normalize_ether_type("ipv4") == "0x0800"
        assert normalize_ether_type("ip") == "0x0800"
        # The ipv6 alias is removed; use 0x86dd or ETHERTYPE_IPV6 instead.
        with pytest.raises(AclCliBackendError):
            normalize_ether_type("ipv6")
        assert normalize_ether_type("ARP") == "0x0806"
        assert normalize_ether_type("vlan") == "0x8100"
        assert normalize_ether_type("lldp") == "0x88cc"
        assert normalize_ether_type("mpls") == "0x8847"
        assert normalize_ether_type("roce") == "0x8915"

    def test_yang_names(self):
        assert normalize_ether_type("ETHERTYPE_IPV4") == "0x0800"
        assert normalize_ether_type("ETHERTYPE_ARP") == "0x0806"

    def test_numeric(self):
        assert normalize_ether_type("0x800") == "0x0800"
        assert normalize_ether_type("0X86DD") == "0x86dd"
        assert normalize_ether_type("2048") == "0x0800"
        assert normalize_ether_type("35020") == "0x88cc"

    def test_invalid(self):
        with pytest.raises(AclCliBackendError):
            normalize_ether_type("bogus")
        with pytest.raises(AclCliBackendError):
            normalize_ether_type("80")  # below 1536
        with pytest.raises(AclCliBackendError):
            normalize_ether_type("0x10000")  # above 0xffff
        with pytest.raises(AclCliBackendError):
            normalize_ether_type("")


class TestNormalizeIpProtocol(object):
    def test_numeric(self):
        assert normalize_ip_protocol("6") == "6"
        assert normalize_ip_protocol("17") == "17"
        assert normalize_ip_protocol("143") == "143"

    def test_hex_numeric(self):
        assert normalize_ip_protocol("0x06") == "6"
        assert normalize_ip_protocol("0x11") == "17"
        assert normalize_ip_protocol("0x8f") == "143"

    def test_aliases(self):
        assert normalize_ip_protocol("TCP") == "6"
        assert normalize_ip_protocol("udp") == "17"
        assert normalize_ip_protocol("icmp") == "1"
        assert normalize_ip_protocol("ICMPV6") == "58"

    def test_invalid(self):
        with pytest.raises(AclCliBackendError):
            normalize_ip_protocol("144")
        with pytest.raises(AclCliBackendError):
            normalize_ip_protocol("0")
        with pytest.raises(AclCliBackendError):
            normalize_ip_protocol("bogus")


class TestNormalizeIpType(object):
    def test_values(self):
        # Whitelist: ipv4any/arp only.
        assert normalize_ip_type("ipv4any") == "IPV4ANY"
        assert normalize_ip_type("ARP") == "ARP"
        assert normalize_ip_type("Ipv4Any") == "IPV4ANY"

    def test_invalid(self):
        with pytest.raises(AclCliBackendError):
            normalize_ip_type("bogus")


class TestNormalizeTcpFlags(object):
    def test_explicit_data_mask(self):
        assert normalize_tcp_flags("0x12/0x12") == "0x12/0x12"
        assert normalize_tcp_flags("0x02/0xff") == "0x02/0xff"
        assert normalize_tcp_flags("2/255") == "0x02/0xff"

    def test_aliases(self):
        assert normalize_tcp_flags("syn") == "0x02/0x02"
        assert normalize_tcp_flags("SYN,ACK") == "0x12/0x12"
        assert normalize_tcp_flags("fin,rst,psh") == "0x0d/0x0d"

    def test_bare_number(self):
        assert normalize_tcp_flags("0x2") == "0x02/0x02"

    def test_invalid(self):
        with pytest.raises(AclCliBackendError):
            normalize_tcp_flags("xyz")
        with pytest.raises(AclCliBackendError):
            normalize_tcp_flags("0x100")


class TestNormalizeDscp(object):
    def test_values(self):
        assert normalize_dscp("48") == "48"
        assert normalize_dscp("0") == "0"
        assert normalize_dscp("63") == "63"
        assert normalize_dscp("48/63") == "48/63"
        assert normalize_dscp("48/0x3f") == "48/0x3f"
        assert normalize_dscp("0x1/0x3") == "0x1/0x3"
        assert normalize_dscp("48/15") == "48/15"

    def test_hex_values(self):
        assert normalize_dscp("0x30") == "48"
        assert normalize_dscp("0x0") == "0"
        assert normalize_dscp("0x3f") == "63"
        assert normalize_dscp("0x30/0x3f") == "0x30/0x3f"
        assert normalize_dscp("0x30/63") == "0x30/63"
        assert normalize_dscp("48/0x3f") == "48/0x3f"

    def test_invalid(self):
        with pytest.raises(AclCliBackendError):
            normalize_dscp("64")
        with pytest.raises(AclCliBackendError):
            normalize_dscp("0x40")
        with pytest.raises(AclCliBackendError):
            normalize_dscp("48/64")
        with pytest.raises(AclCliBackendError):
            normalize_dscp("48/0x40")
        with pytest.raises(AclCliBackendError):
            normalize_dscp("abc")
        with pytest.raises(AclCliBackendError):
            normalize_dscp("0xzz")


class TestNormalizePort(object):
    def test_values(self):
        assert normalize_port("22") == "22"
        assert normalize_port("65535") == "65535"
        assert normalize_port("0x16") == "22"
        assert normalize_port("0xFFFF") == "65535"

    def test_invalid(self):
        for bad in ("0", "65536", "abc", "", "0x10000", "0x0"):
            with pytest.raises(AclCliBackendError):
                normalize_port(bad)


class TestNormalizePortRange(object):
    def test_values(self):
        assert normalize_port_range("1000-2000") == "1000-2000"
        assert normalize_port_range("010-020") == "10-20"
        assert normalize_port_range("0x3e8-0x7d0") == "1000-2000"
        assert normalize_port_range("0x16-0x50") == "22-80"
        assert normalize_port_range("0x16-443") == "22-443"

    def test_invalid(self):
        for bad in ("2000-1000", "10", "10-20-30", "abc", "a-b", "0x0-0x10", "0x10000-0x10010"):
            with pytest.raises(AclCliBackendError):
                normalize_port_range(bad)


class TestNormalizeIcmp(object):
    def test_values(self):
        assert normalize_icmp_value("0") == "0"
        assert normalize_icmp_value("255") == "255"

    def test_hex_values(self):
        assert normalize_icmp_value("0x00") == "0"
        assert normalize_icmp_value("0x08") == "8"
        assert normalize_icmp_value("0xff") == "255"

    def test_invalid(self):
        for bad in ("256", "-1", "abc", "0x100"):
            with pytest.raises(AclCliBackendError):
                normalize_icmp_value(bad)


class TestNormalizeVlan(object):
    def test_values(self):
        assert normalize_vlan("1") == "1"
        assert normalize_vlan("4094") == "4094"

    def test_hex_values(self):
        assert normalize_vlan("0x1") == "1"
        assert normalize_vlan("0x64") == "100"
        assert normalize_vlan("0xFFE") == "4094"

    def test_invalid(self):
        for bad in ("0", "4095", "abc", "0x0", "0xFFF"):
            with pytest.raises(AclCliBackendError):
                normalize_vlan(bad)


# ---------------------------------------------------------------------------
# IP version consistency
# ---------------------------------------------------------------------------

class TestIpVersionChecks(object):
    def test_rule_mixed_versions_rejected(self):
        with pytest.raises(AclCliBackendError) as e:
            check_rule_ip_version({"SRC_IP": "1.1.1.1", "DST_IPV6": "::1"})
        assert e.value.exit_code == EXIT_IP_VERSION_MIXED

    def test_arp_is_ipv4_context(self):
        # ARP is IPv4-only in YANG.
        with pytest.raises(AclCliBackendError) as e:
            check_rule_ip_version(
                {"IP_TYPE": "ARP", "SRC_IPV6": "2001:db8::1/128"})
        assert e.value.exit_code == EXIT_IP_VERSION_MIXED
        assert check_rule_ip_version(
            {"IP_TYPE": "ARP", "SRC_IP": "10.0.0.1"}) == {"v4"}

    def test_rule_versions(self):
        assert check_rule_ip_version({}) == set()
        assert check_rule_ip_version({"SRC_IP": "1.1.1.1"}) == {"v4"}
        assert check_rule_ip_version({"SRC_IPV6": "::1"}) == {"v6"}
        assert check_rule_ip_version(
            {"ETHER_TYPE": "0x0800", "SRC_IP": "1.1.1.1"}) == {"v4"}
        assert check_rule_ip_version({"IP_TYPE": "ipv6any"}) == {"v6"}
        assert check_rule_ip_version({"IP_PROTOCOL": "58"}) == {"v6"}
        assert check_rule_ip_version({"IP_PROTOCOL": "6"}) == set()

    def test_table_mixed_versions_rejected(self):
        with pytest.raises(AclCliBackendError) as e:
            check_table_ip_version(
                [{"SRC_IP": "1.1.1.1"}], {"v6"})
        assert e.value.exit_code == EXIT_IP_VERSION_MIXED

    def test_table_accepts_matching(self):
        assert check_table_ip_version([], {"v6"}) is None
        assert check_table_ip_version(
            [{"SRC_IPV6": "::1"}], {"v6"}) is None


# ---------------------------------------------------------------------------
# Table validation
# ---------------------------------------------------------------------------

class TestValidateTable(object):
    def test_ctrlplane_ok(self):
        table_type, services, notes = validate_table(
            "CTRLPLANE", "ingress", "SSH", None)
        assert table_type == "CTRLPLANE"
        assert services == ["SSH"]
        assert notes == []

    def test_ctrlplane_requires_services(self):
        with pytest.raises(AclCliBackendError):
            validate_table("CTRLPLANE", "ingress", None, None)
        with pytest.raises(AclCliBackendError):
            validate_table("CTRLPLANE", "ingress", "bogus_service", None)

    def test_ctrlplane_ingress_only(self):
        with pytest.raises(AclCliBackendError):
            validate_table("CTRLPLANE", "egress", "SSH", None)

    def test_ctrlplane_ports_ignored(self):
        table_type, services, notes = validate_table(
            "CTRLPLANE", "ingress", "SSH", ["Ethernet0"])
        assert len(notes) == 1
        assert "ports" in notes[0]

    def test_data_plane_services_ignored(self):
        table_type, services, notes = validate_table(
            "L3", "ingress", "SNMP", None)
        assert services is None
        assert len(notes) == 1
        assert "services" in notes[0]

    def test_invalid_type(self):
        with pytest.raises(AclCliBackendError):
            validate_table("L3V6", "ingress", None, None)

    def test_type_case_normalized(self):
        table_type, _, _ = validate_table("mirror", "ingress", None, None)
        assert table_type == "MIRROR"


# ---------------------------------------------------------------------------
# Rule validation
# ---------------------------------------------------------------------------

class TestValidateRule(object):
    L3 = {"type": "L3", "stage": "ingress"}

    def test_basic_l3_rule(self):
        fields = validate_rule(
            "L3", self.L3, "DROP",
            {"src_ip": "10.1.1.1", "dst_ip": "20.0.0.0/8"})
        assert fields == {
            "SRC_IP": "10.1.1.1",
            "DST_IP": "20.0.0.0/8",
        }

    def test_l3_accepts_in_ports(self):
        # IN_PORTS is valid on L3 too (aclorch.cpp:4048 L3 default match set).
        fields = validate_rule(
            "L3", self.L3, "DROP",
            {"ip_type": "ipv4any", "in_ports": "Ethernet0,Ethernet4"})
        assert fields["IN_PORTS"] == "Ethernet0,Ethernet4"

    def test_in_ports_list_normalized(self):
        fields = validate_rule(
            "MIRROR", {"type": "MIRROR", "stage": "ingress"}, "MIRROR",
            {"mirror_ingress_action": "s1", "ip_type": "ipv4any",
             "in_ports": ["Ethernet0", "Ethernet4"]})
        assert fields["IN_PORTS"] == "Ethernet0,Ethernet4"

    def test_action_whitelist(self):
        with pytest.raises(AclCliBackendError):
            validate_rule("L3", self.L3, "ACCEPT", {})
        with pytest.raises(AclCliBackendError):
            validate_rule("MIRROR", {"type": "MIRROR"}, "DROP", {})

    def test_redirect_needs_target(self):
        with pytest.raises(AclCliBackendError):
            validate_rule("L3", self.L3, "REDIRECT", {})
        fields = validate_rule(
            "L3", self.L3, "REDIRECT", {"redirect_target": "10.0.0.1"})
        assert fields["REDIRECT_ACTION"] == "10.0.0.1"

    def test_redirect_target_without_action_rejected(self):
        with pytest.raises(AclCliBackendError):
            validate_rule("L3", self.L3, "DROP", {"redirect_target": "10.0.0.1"})

    def test_mirror_needs_session(self):
        mirror_table = {"type": "MIRROR"}
        with pytest.raises(AclCliBackendError):
            validate_rule("MIRROR", mirror_table, "MIRROR", {})
        with pytest.raises(AclCliBackendError):
            # mirror_ingress_action is MIRROR type only
            validate_rule(
                "L3", self.L3, "DROP", {"mirror_ingress_action": "s1"})

    def test_mirror_supports_dscp_vlan_and_ranges(self):
        mirror_table = {"type": "MIRROR", "stage": "ingress"}
        fields = validate_rule(
            "MIRROR", mirror_table, "MIRROR",
            {"mirror_ingress_action": "s1", "ip_protocol": "17",
             "ip_type": "ipv4any", "dscp": "48", "vlan_id": "100",
             "l4_dst_port_range": "1000-2000"})
        assert fields["DSCP"] == "48"
        assert fields["VLAN_ID"] == "100"
        assert fields["L4_DST_PORT_RANGE"] == "1000-2000"

    def test_l4_port_range_without_classifier_rejected(self):
        # L4 ranges read the L4 header: no protocol, no IPv4 pin -> error.
        for table_type, table, action, options in (
                ("L3", self.L3, "DROP", {"l4_dst_port_range": "1000-2000"}),
                ("MIRROR", {"type": "MIRROR", "stage": "ingress"}, "MIRROR",
                 {"mirror_ingress_action": "s1",
                  "l4_src_port_range": "1000-2000"})):
            with pytest.raises(AclCliBackendError) as exc:
                validate_rule(table_type, table, action, options)
            assert "--ip-protocol 6 (tcp) or 17 (udp)" in str(exc.value)
            assert "--ip-type ipv4any" in str(exc.value)
            assert "--ether-type 0x0800" in str(exc.value)

    def test_l4_port_range_with_protocol_or_ipv4_pin_ok(self):
        # Protocol, or the IPv4 pin (ip-type ipv4any / ether-type 0x0800),
        # satisfies the requirement.
        for options in ({"ip_protocol": "6", "l4_dst_port_range": "1000-2000"},
                        {"ip_type": "ipv4any",
                         "l4_dst_port_range": "1000-2000"},
                        {"ether_type": "0x0800",
                         "l4_dst_port_range": "1000-2000"}):
            validate_rule("L3", self.L3, "DROP", options)

    def test_l3_supports_l4_port_ranges(self):
        # L3 tables get ACL_RANGE_TYPE via stageMandatoryMatchFields
        # (aclorch.cpp:459-472, injected at aclorch.cpp:5076), so both
        # range options are valid on L3.
        fields = validate_rule(
            "L3", self.L3, "DROP",
            {"ip_protocol": "6", "l4_src_port_range": "1000-2000",
             "l4_dst_port_range": "80-443"})
        assert fields["L4_SRC_PORT_RANGE"] == "1000-2000"
        assert fields["L4_DST_PORT_RANGE"] == "80-443"

    def test_l3_supports_dscp_ecn_roce(self):
        fields = validate_rule(
            "L3", self.L3, "DROP",
            {"ip_protocol": "udp", "ip_type": "ipv4any", "dscp": "48", "ecn": "2",
             "bth_opcode": "0x11/0xff", "aeth_syndrome": "31/255",
             "l4_dst_port": "4791"})
        assert fields["DSCP"] == "48"
        assert fields["ECN"] == "2"
        assert fields["BTH_OPCODE"] == "0x11/0xff"
        assert fields["AETH_SYNDROME"] == "0x1f/0xff"

    def test_mirror_supports_ecn_and_roce(self):
        fields = validate_rule(
            "MIRROR", {"type": "MIRROR", "stage": "ingress"}, "MIRROR",
            {"mirror_ingress_action": "s1", "ip_protocol": "17", "ecn": "3",
             "bth_opcode": "17/255", "aeth_syndrome": "0x1F/0xFF",
             "l4_dst_port": "4791"})
        assert fields["ECN"] == "3"
        assert fields["BTH_OPCODE"] == "0x11/0xff"
        assert fields["AETH_SYNDROME"] == "0x1f/0xff"

    def test_roce_requires_l4_dst_port(self):
        # RoCEv2 BTH rides UDP dst port 4791: L4 dst port required.
        for options in ({"bth_opcode": "0x11/0xff"}, {"aeth_syndrome": "31"},
                        {"bth_opcode": "0x11/0xff", "aeth_syndrome": "31"}):
            with pytest.raises(AclCliBackendError):
                validate_rule("L3", self.L3, "DROP", options)
            with pytest.raises(AclCliBackendError):
                validate_rule("MIRROR", {"type": "MIRROR", "stage": "ingress"},
                              "MIRROR", dict(options, mirror_ingress_action="s1"))

    def test_dscp_without_classifier_rejected(self):
        # DSCP alone: hard error (user decision 2026-12-16).
        with pytest.raises(AclCliBackendError) as exc:
            validate_rule("L3", self.L3, "DROP", {"dscp": "46"})
        assert "--src-ip or --dst-ip" in str(exc.value)

    def test_dscp_classifier_variants_ok(self):
        # Any of ether-type / ip-type / ip-protocol / src-ip / dst-ip
        # satisfies the DSCP companion requirement.
        for options in ({"dscp": "46", "ether_type": "0x0800"},
                        {"dscp": "46", "ether_type": "ipv4"},
                        {"dscp": "46", "ip_type": "arp"},
                        {"dscp": "46", "ip_protocol": "6"},
                        {"dscp": "46", "src_ip": "10.0.0.1/32"},
                        {"dscp": "46", "dst_ip": "10.0.0.2/32"}):
            fields = validate_rule("L3", self.L3, "DROP", options)
            assert fields["DSCP"] == "46"
        fields = validate_rule(
            "L3", self.L3, "DROP", {"dscp": "0x1/0x3", "ether_type": "ipv4"})
        assert fields["DSCP"] == "0x1/0x3"
        # v6 addresses: MIRROR only (L3 is IPv4-only).
        fields = validate_rule(
            "MIRROR", {"type": "MIRROR", "stage": "ingress"}, "MIRROR",
            {"mirror_ingress_action": "s1", "dscp": "46",
             "src_ip": "2001:db8::1/128"})
        assert fields["DSCP"] == "46"

    def test_vlan_requires_classifier(self):
        # --vlan-id needs one of ether-type / ip-type / ip-protocol /
        # src-ip / dst-ip (any value), hard error without any
        # (user decision 2026-12-16).
        with pytest.raises(AclCliBackendError) as exc:
            validate_rule("L3", self.L3, "DROP", {"vlan_id": "100"})
        assert "--src-ip or --dst-ip" in str(exc.value)
        for options in ({"vlan_id": "100", "ether_type": "0x8100"},
                        {"vlan_id": "100", "ether_type": "vlan"},
                        {"vlan_id": "100", "ip_type": "ipv4any"},
                        {"vlan_id": "100", "ip_protocol": "6"},
                        {"vlan_id": "100", "src_ip": "10.0.0.1/32"},
                        {"vlan_id": "100", "dst_ip": "10.0.0.2/32"}):
            fields = validate_rule("L3", self.L3, "DROP", options)
            assert fields["VLAN_ID"] == "100"

    def test_ecn_requires_classifier(self):
        # ECN reads the IPv4 ToS byte: same companion rule as DSCP
        # (user decision 2026-12-16).
        with pytest.raises(AclCliBackendError) as exc:
            validate_rule("L3", self.L3, "DROP", {"ecn": "2"})
        assert "--src-ip or --dst-ip" in str(exc.value)
        for options in ({"ecn": "2", "ether_type": "0x0800"},
                        {"ecn": "2", "ip_type": "ipv4any"},
                        {"ecn": "2", "ip_protocol": "6"},
                        {"ecn": "2", "src_ip": "10.0.0.1/32"},
                        {"ecn": "2", "dst_ip": "10.0.0.2/32"}):
            fields = validate_rule("L3", self.L3, "DROP", options)
            assert fields["ECN"] == "2"

    def test_in_ports_requires_classifier(self):
        # Data-plane --in-ports also needs a frame/protocol classifier;
        # CTRLPLANE keeps IN_PORTS-only rules (caclmgrd subset).
        with pytest.raises(AclCliBackendError) as exc:
            validate_rule("L3", self.L3, "DROP",
                          {"in_ports": "Ethernet0,Ethernet4"})
        assert "--src-ip or --dst-ip" in str(exc.value)
        for options in ({"in_ports": "Ethernet0,Ethernet4",
                         "ether_type": "0x0800"},
                        {"in_ports": "Ethernet0,Ethernet4",
                         "ip_type": "ipv4any"},
                        {"in_ports": "Ethernet0,Ethernet4",
                         "ip_protocol": "6"},
                        {"in_ports": "Ethernet0,Ethernet4",
                         "src_ip": "10.0.0.1/32"},
                        {"in_ports": "Ethernet0,Ethernet4",
                         "dst_ip": "10.0.0.2/32"}):
            fields = validate_rule("L3", self.L3, "DROP", options)
            assert fields["IN_PORTS"] == "Ethernet0,Ethernet4"
        ctrl_fields = validate_rule(
            "CTRLPLANE", {"type": "CTRLPLANE", "services": ["SNMP"]},
            "ACCEPT", {"in_ports": "eth0"})
        assert ctrl_fields["IN_PORTS"] == "eth0"

    def test_ecn_validation(self):
        assert normalize_ecn("0") == "0"
        assert normalize_ecn("3") == "3"
        assert normalize_ecn("0x2") == "2"
        assert normalize_ecn("0X03") == "3"
        for bad in ("4", "-1", "0x4", "abc"):
            with pytest.raises(AclCliBackendError):
                normalize_ecn(bad)

    def test_roce_fields_validation(self):
        # Bare value defaults to mask 0xff; decimal/0X canonicalized
        # (YANG pattern 0xNN/0xNN).
        assert normalize_bth_opcode("0x11/0xff") == "0x11/0xff"
        assert normalize_bth_opcode("17/255") == "0x11/0xff"
        assert normalize_bth_opcode("0X9/0Xff") == "0x09/0xff"
        assert normalize_bth_opcode("0x11") == "0x11/0xff"
        assert normalize_bth_opcode("17") == "0x11/0xff"
        assert normalize_aeth_syndrome("0x1f/0xff") == "0x1f/0xff"
        assert normalize_aeth_syndrome("31/255") == "0x1f/0xff"
        assert normalize_aeth_syndrome("31") == "0x1f/0xff"
        with pytest.raises(AclCliBackendError):
            normalize_bth_opcode("0x1/0x2/0x3")
        with pytest.raises(AclCliBackendError):
            normalize_aeth_syndrome("0x1f/256")
        with pytest.raises(AclCliBackendError):
            normalize_bth_opcode("abc/0xff")

    def test_roce_fields_rejected_on_ctrlplane(self):
        cp = {"type": "CTRLPLANE", "services": ["SNMP"]}
        for option in ("dscp", "ecn", "bth_opcode", "aeth_syndrome"):
            with pytest.raises(AclCliBackendError):
                validate_rule("CTRLPLANE", cp, "ACCEPT", {option: "1"})

    def test_l4_without_classifier_rejected(self):
        # Exact ports: no protocol and no IPv4 pin -> hard error;
        # ip-type ipv4any / ether-type 0x0800 / a v4 address satisfy it.
        with pytest.raises(AclCliBackendError) as exc:
            validate_rule("L3", self.L3, "DROP", {"l4_dst_port": "22"})
        assert "--ip-protocol 6 (tcp) or 17 (udp)" in str(exc.value)
        assert "--ip-type ipv4any" in str(exc.value)
        for options in ({"l4_src_port": "22", "ip_type": "ipv4any"},
                        {"l4_dst_port": "22", "ether_type": "0x0800"},
                        {"l4_dst_port": "22", "src_ip": "10.0.0.1/32"},
                        {"l4_src_port": "22", "dst_ip": "10.0.0.2/32"},
                        {"l4_src_port_range": "1000-2000",
                         "src_ip": "10.0.0.1/32"}):
            validate_rule("L3", self.L3, "DROP", options)

    def test_l4_protocol_mismatch(self):
        # ICMP (1) is not a transport protocol for L4 port matches.
        with pytest.raises(AclCliBackendError):
            validate_rule(
                "L3", self.L3, "DROP",
                {"l4_src_port": "22", "ip_protocol": "1"})

    def test_l4_ok(self):
        fields = validate_rule(
            "L3", self.L3, "DROP",
            {"l4_src_port": "22", "l4_dst_port": "80", "ip_protocol": "6"})
        assert fields["L4_SRC_PORT"] == "22"
        assert fields["L4_DST_PORT"] == "80"
        assert fields["IP_PROTOCOL"] == "6"

    def test_tcp_flags_require_tcp(self):
        with pytest.raises(AclCliBackendError):
            validate_rule(
                "L3", self.L3, "DROP",
                {"tcp_flags": "syn", "ip_protocol": "17"})
        fields = validate_rule(
            "L3", self.L3, "DROP", {"tcp_flags": "0x2", "ip_protocol": "6"})
        assert fields["TCP_FLAGS"] == "0x02/0x02"

    def test_icmp_protocol_mismatch(self):
        with pytest.raises(AclCliBackendError):
            validate_rule(
                "L3", self.L3, "DROP", {"icmp_type": "0", "ip_protocol": "6"})
        fields = validate_rule(
            "L3", self.L3, "DROP", {"icmp_type": "8", "ip_protocol": "1"})
        assert fields["ICMP_TYPE"] == "8"

    def test_in_ports_format(self):
        # Pure format validation (normalize_in_ports): empty/blank segments.
        for bad in ("", ",", "Ethernet0,,Ethernet1"):
            with pytest.raises(AclCliBackendError):
                normalize_in_ports(bad)
        assert normalize_in_ports(" Ethernet0 , Ethernet4 ") == "Ethernet0,Ethernet4"

    def test_ctrlplane_restricted_matches(self):
        cp = {"type": "CTRLPLANE", "services": ["SNMP"]}
        with pytest.raises(AclCliBackendError):
            validate_rule(
                "CTRLPLANE", cp, "ACCEPT", {"l4_dst_port": "161"})
        # IP_PROTOCOL would be silently ignored by caclmgrd (services decide)
        with pytest.raises(AclCliBackendError):
            validate_rule(
                "CTRLPLANE", cp, "ACCEPT", {"ip_protocol": "17"})
        # With EXTERNAL_CLIENT service, L4 destination ports are allowed
        cp_ext = {"type": "CTRLPLANE", "services": ["EXTERNAL_CLIENT"]}
        fields = validate_rule(
            "CTRLPLANE", cp_ext, "ACCEPT", {"l4_dst_port": "161"})
        assert fields["L4_DST_PORT"] == "161"
        fields = validate_rule(
            "CTRLPLANE", cp_ext, "ACCEPT", {"l4_dst_port_range": "1000-2000"})
        assert fields["L4_DST_PORT_RANGE"] == "1000-2000"
        # ICMP-type is never allowed on control plane
        with pytest.raises(AclCliBackendError):
            validate_rule(
                "CTRLPLANE", cp_ext, "ACCEPT", {"icmp_type": "8"})

    def test_ctrlplane_tcp_flags_normalized(self):
        cp = {"type": "CTRLPLANE", "services": ["SSH"]}
        fields = validate_rule(
            "CTRLPLANE", cp, "DROP", {"tcp_flags": "syn,ack"})
        assert fields["TCP_FLAGS"] == "0x12/0x12"

    def test_ctrlplane_accept_drop_only(self):
        cp = {"type": "CTRLPLANE", "services": ["SSH"]}
        with pytest.raises(AclCliBackendError):
            validate_rule("CTRLPLANE", cp, "FORWARD", {})


# ---------------------------------------------------------------------------
# Control plane lockout analysis
# ---------------------------------------------------------------------------

class TestPriorityValue(object):
    def test_range_0_65535(self):
        # CLI range 0-65535, separate from the legacy full-mode default.
        assert cli_backend._priority_value("0") == 0
        assert cli_backend._priority_value("65535") == 65535
        for bad in ("-1", "65536", "abc", ""):
            with pytest.raises(AclCliBackendError):
                cli_backend._priority_value(bad)


class TestCtrlplaneEffective(object):
    def test_no_rules_denies(self):
        # After a change leaving the service without any CTRLPLANE rule, the
        # conservative answer is "the table no longer permits the session"
        # so removals get a confirmation.
        allowed, reason = check_ctrlplane_effective([], "10.1.1.1")
        assert not allowed
        assert reason

    def test_no_session_allows(self):
        allowed, _ = check_ctrlplane_effective(
            [{"SRC_IP": "0.0.0.0/0", "PACKET_ACTION": "DROP"}], None)
        assert allowed

    def test_accept_rule_allows(self):
        allowed, _ = check_ctrlplane_effective(
            [{"SRC_IP": "10.1.1.1", "PACKET_ACTION": "ACCEPT"}], "10.1.1.1")
        assert allowed

    def test_drop_rule_blocks(self):
        allowed, reason = check_ctrlplane_effective(
            [{"SRC_IP": "10.1.1.1", "PACKET_ACTION": "DROP"}], "10.1.1.1")
        assert not allowed
        assert reason

    def test_higher_priority_accept_wins(self):
        allowed, _ = check_ctrlplane_effective(
            [{"SRC_IP": "10.1.1.1", "PACKET_ACTION": "ACCEPT",
              "PRIORITY": "9000"},
             {"SRC_IP": "10.1.1.1", "PACKET_ACTION": "DROP",
              "PRIORITY": "1000"}],
            "10.1.1.1")
        assert allowed

    def test_drop_rule_without_src_blocks(self):
        # A DROP rule with no SRC match applies to every source, including
        # the management session
        allowed, _ = check_ctrlplane_effective(
            [{"PACKET_ACTION": "DROP", "PRIORITY": "500"}], "10.1.1.1")
        assert not allowed

    def test_accept_rule_without_src_allows(self):
        allowed, _ = check_ctrlplane_effective(
            [{"PACKET_ACTION": "ACCEPT", "PRIORITY": "500"}], "10.1.1.1")
        assert allowed

    def test_in_ports_rules_skipped(self):
        # A session cannot be matched against IN_PORTS rules; they are
        # ignored for the analysis and the session is considered blocked
        # only by rules that actually match it.
        allowed, _ = check_ctrlplane_effective(
            [{"IN_PORTS": "Ethernet0", "PACKET_ACTION": "DROP"}], "10.1.1.1")
        assert allowed

    def test_v6_session_not_matched_by_v4_rules(self):
        allowed, _ = check_ctrlplane_effective(
            [{"SRC_IP": "10.1.1.1", "PACKET_ACTION": "DROP"}],
            "fd00::1")
        assert allowed

    def test_unparsable_session_ip_allows(self):
        # A malformed SSH_CONNECTION must not crash the check; it degrades
        # to "could not determine" semantics (review finding)
        allowed, reason = check_ctrlplane_effective(
            [{"PACKET_ACTION": "DROP", "PRIORITY": "500"}], "not-an-ip")
        assert allowed
        assert "could not be parsed" in reason


# ---------------------------------------------------------------------------
# Hardware apply / rollback (mock STATE_DB)
# ---------------------------------------------------------------------------

class TestApplyToHw(object):
    def test_control_plane_write(self, configdb):
        ops = [("ACL_TABLE", "CP_TEST", {"type": "CTRLPLANE"})]
        apply_to_hw(configdb, None, ops, control_plane=True)
        assert configdb.get_entry("ACL_TABLE", "CP_TEST") == \
            {"type": "CTRLPLANE"}
        configdb.set_entry("ACL_TABLE", "CP_TEST", None)

    def test_skip_verify_write(self, configdb, skip_verify_ok):
        ops = [("ACL_TABLE", "SV_TEST", {"type": "L3"})]
        apply_to_hw(configdb, None, ops, skip_verify=True)
        assert configdb.get_entry("ACL_TABLE", "SV_TEST") == {"type": "L3"}
        configdb.set_entry("ACL_TABLE", "SV_TEST", None)

    def test_verify_success_keeps_write(self, configdb):
        stub = FakeStateDb(
            {"ACL_TABLE_TABLE|SV_TEST2": {"status": "ACTIVE"}})
        with mock.patch.object(
                cli_backend, "_connect_statedb", return_value=stub):
            apply_to_hw(
                configdb, None,
                [("ACL_TABLE", "SV_TEST2", {"type": "L3"})])
        assert configdb.get_entry("ACL_TABLE", "SV_TEST2") == {"type": "L3"}
        configdb.set_entry("ACL_TABLE", "SV_TEST2", None)

    def test_verify_inactive_rolls_back(self, configdb):
        stub = FakeStateDb(
            {"ACL_TABLE_TABLE|RB_TEST": {"status": "INACTIVE"}})
        configdb.set_entry("ACL_TABLE", "RB_TEST", {"type": "L3"})
        with mock.patch.object(
                cli_backend, "_connect_statedb", return_value=stub):
            with pytest.raises(AclCliBackendError):
                apply_to_hw(
                    configdb, None,
                    [("ACL_TABLE", "RB_TEST", {"type": "L3"})])
        # Rolled back to the snapshot
        assert configdb.get_entry("ACL_TABLE", "RB_TEST") == {"type": "L3"}
        configdb.set_entry("ACL_TABLE", "RB_TEST", None)

    def test_verify_timeout_rolls_back(self, configdb, monkeypatch):
        monkeypatch.setattr(cli_backend, "VERIFY_TIMEOUT_SECS", 0.2)
        monkeypatch.setattr(cli_backend, "VERIFY_POLL_INTERVAL_SECS", 0.05)
        # STATE_DB returns nothing -> never ACTIVE -> timeout
        stub = FakeStateDb({})
        configdb.set_entry("ACL_TABLE", "RB_TEST2", None)
        with mock.patch.object(
                cli_backend, "_connect_statedb", return_value=stub):
            with pytest.raises(AclCliBackendError) as e:
                apply_to_hw(
                    configdb, None,
                    [("ACL_TABLE", "RB_TEST2", {"type": "L3"})])
        assert "--skip-verify" in str(e.value)
        assert configdb.get_entry("ACL_TABLE", "RB_TEST2") in (None, {})

    def test_verify_success_orchagent_spelling(self, configdb):
        # orchagent writes "Active" (aclorch.cpp:528), not "ACTIVE"
        stub = FakeStateDb(
            {"ACL_TABLE_TABLE|SV_ACT": {"status": "Active"}})
        with mock.patch.object(
                cli_backend, "_connect_statedb", return_value=stub):
            apply_to_hw(
                configdb, None,
                [("ACL_TABLE", "SV_ACT", {"type": "L3"})])
        assert configdb.get_entry("ACL_TABLE", "SV_ACT") == {"type": "L3"}
        configdb.set_entry("ACL_TABLE", "SV_ACT", None)

    def test_verify_inactive_orchagent_spelling_rolls_back(self, configdb):
        # orchagent writes "Inactive" (aclorch.cpp:528), not "INACTIVE"
        stub = FakeStateDb(
            {"ACL_TABLE_TABLE|RB_INACT": {"status": "Inactive"}})
        configdb.set_entry("ACL_TABLE", "RB_INACT", {"type": "L3"})
        with mock.patch.object(
                cli_backend, "_connect_statedb", return_value=stub):
            with pytest.raises(AclCliBackendError):
                apply_to_hw(
                    configdb, None,
                    [("ACL_TABLE", "RB_INACT", {"type": "MIRROR"})])
        assert configdb.get_entry("ACL_TABLE", "RB_INACT") == {"type": "L3"}
        configdb.set_entry("ACL_TABLE", "RB_INACT", None)

    def test_rollback_deletes_new_entries(self, configdb, monkeypatch):
        # A rolled-back write of a NEW entry must be DELETED (set_entry with
        # None), not overwritten with an empty hash which would leave a
        # residue entry in Redis (review finding)
        monkeypatch.setattr(cli_backend, "VERIFY_TIMEOUT_SECS", 0.2)
        monkeypatch.setattr(cli_backend, "VERIFY_POLL_INTERVAL_SECS", 0.05)
        stub = FakeStateDb({})
        configdb.set_entry("ACL_TABLE", "RB_NEW", None)
        with mock.patch.object(
                cli_backend, "_connect_statedb", return_value=stub):
            with mock.patch.object(
                    configdb, "set_entry", wraps=configdb.set_entry) as spy:
                with pytest.raises(AclCliBackendError):
                    apply_to_hw(
                        configdb, None,
                        [("ACL_TABLE", "RB_NEW", {"type": "L3"})])
        assert mock.call("ACL_TABLE", "RB_NEW", None) in spy.call_args_list
        assert configdb.get_entry("ACL_TABLE", "RB_NEW") in (None, {})


# ---------------------------------------------------------------------------
# Lockout protection service isolation (review finding: caclmgrd builds one
# iptables ruleset per service, so only tables sharing a service with the
# changed table contribute rules to the analysis)
# ---------------------------------------------------------------------------

class TestLockoutServiceFiltering(object):
    @pytest.fixture
    def two_services(self, configdb, monkeypatch):
        configdb.set_entry("ACL_TABLE", "SSH_PROTECT", {
            "type": "CTRLPLANE", "services": ["SSH"],
            "stage": "ingress", "policy_desc": "ssh"})
        configdb.set_entry("ACL_TABLE", "SNMP_PROTECT", {
            "type": "CTRLPLANE", "services": ["SNMP"],
            "stage": "ingress", "policy_desc": "snmp"})
        configdb.set_entry("ACL_RULE", "SNMP_PROTECT|DENY_ALL",
                           {"PRIORITY": "500", "PACKET_ACTION": "DROP"})
        monkeypatch.setattr(cli_backend, "get_mgmt_session_ip",
                            lambda: "10.1.1.5")
        yield configdb
        configdb.set_entry("ACL_TABLE", "SSH_PROTECT", None)
        configdb.set_entry("ACL_TABLE", "SNMP_PROTECT", None)
        configdb.set_entry("ACL_RULE", "SNMP_PROTECT|DENY_ALL", None)
        configdb.set_entry("ACL_RULE", "SSH_PROTECT|ALLOW", None)

    def test_other_service_drop_all_is_ignored(self, two_services):
        # The SNMP-only DROP-all rule must not make an SSH table change look
        # like a lockout (caclmgrd keeps per-service iptables rulesets)
        configdb = two_services
        final = {"SSH_PROTECT|ALLOW": {
            "PRIORITY": "100", "PACKET_ACTION": "ACCEPT", "SRC_IP": "10.1.1.0/24"}}
        with mock.patch.object(cli_backend.click, "confirm",
                               side_effect=AssertionError("lockout must not trigger")):
            assert check_lockout(configdb, "SSH_PROTECT", final) is True

    def test_own_service_drop_still_confirms(self, two_services):
        # A DROP-all in the changed table's own service still triggers the
        # confirmation
        configdb = two_services
        final = {"SSH_PROTECT|DENY": {
            "PRIORITY": "100", "PACKET_ACTION": "DROP", "SRC_IP": "0.0.0.0/0"}}
        with mock.patch.object(cli_backend.click, "confirm", return_value=False):
            with pytest.raises(AclCliBackendError):
                check_lockout(configdb, "SSH_PROTECT", final)

    def test_other_service_accept_does_not_mask_lockout(self, two_services):
        # SSH ACCEPT is excluded for an SNMP change: DROP-all still confirms.
        configdb = two_services
        configdb.set_entry("ACL_RULE", "SSH_PROTECT|ALLOW",
                           {"PRIORITY": "9000", "PACKET_ACTION": "ACCEPT",
                            "SRC_IP": "10.1.1.0/24"})
        final = {"SNMP_PROTECT|DENY_ALL": {
            "PRIORITY": "500", "PACKET_ACTION": "DROP"}}
        with mock.patch.object(cli_backend.click, "confirm", return_value=False):
            with pytest.raises(AclCliBackendError):
                check_lockout(configdb, "SNMP_PROTECT", final)

    def test_multi_service_list_table_merges_shared_service(
            self, configdb, monkeypatch):
        # Regression: services parse as a list; shared service merges its
        # ACCEPT rule (old str().split(",") never intersected).
        configdb.set_entry("ACL_TABLE", "MGMT_MULTI", {
            "type": "CTRLPLANE", "services": ["SSH", "SNMP"],
            "stage": "ingress", "policy_desc": "multi"})
        configdb.set_entry("ACL_TABLE", "SSH_PROTECT", {
            "type": "CTRLPLANE", "services": ["SSH"],
            "stage": "ingress", "policy_desc": "ssh"})
        configdb.set_entry("ACL_RULE", "SSH_PROTECT|ALLOW",
                           {"PRIORITY": "9999", "PACKET_ACTION": "ACCEPT",
                            "SRC_IP": "10.1.1.0/24"})
        monkeypatch.setattr(cli_backend, "get_mgmt_session_ip",
                            lambda: "10.1.1.5")
        # Own final rules deny all; the shared-service ACCEPT (higher
        # priority evaluates first) keeps the session reachable.
        final = {"MGMT_MULTI|DENY": {
            "PRIORITY": "900", "PACKET_ACTION": "DROP", "SRC_IP": "0.0.0.0/0"}}
        try:
            with mock.patch.object(cli_backend.click, "confirm",
                                   side_effect=AssertionError(
                                       "lockout must not trigger")):
                assert check_lockout(configdb, "MGMT_MULTI", final) is True
        finally:
            configdb.set_entry("ACL_TABLE", "MGMT_MULTI", None)
            configdb.set_entry("ACL_TABLE", "SSH_PROTECT", None)
            configdb.set_entry("ACL_RULE", "SSH_PROTECT|ALLOW", None)


class TestTableServices(object):
    def test_parses_list_and_string_forms(self):
        # Production form (add_acl_table writes a JSON list)...
        assert _table_services({"services": ["SSH", "SNMP"]}) == {"SSH", "SNMP"}
        assert _table_services({"services": [" ssh "]}) == {"SSH"}
        # ...plus the hand-edited comma separated string form.
        assert _table_services({"services": "ssh,snmp"}) == {"SSH", "SNMP"}
        assert _table_services({}) == set()
        assert _table_services({"services": None}) == set()


# ---------------------------------------------------------------------------
# --in-ports existence validation
# ---------------------------------------------------------------------------

class TestValidateInPorts(object):
    def test_rejects_unknown_port(self, configdb):
        with pytest.raises(AclCliBackendError) as e:
            validate_in_ports(configdb, "Ethernet999")
        assert "do not exist" in str(e.value)

    def test_rejects_malformed_segment(self, configdb):
        # A trailing comma survives normalize_in_ports for list inputs but
        # yields an empty segment at the existence-check split.
        with pytest.raises(AclCliBackendError):
            validate_in_ports(configdb, ["Ethernet0,"])

    def test_accepts_existing_port(self, configdb):
        configdb.set_entry("PORT", "Ethernet42", {"lanes": "65,66"})
        try:
            assert validate_in_ports(configdb, "Ethernet42") == "Ethernet42"
        finally:
            configdb.set_entry("PORT", "Ethernet42", None)

    def test_accepts_portchannel(self, configdb):
        configdb.set_entry("PORTCHANNEL", "PortChannel42", {"members": "Ethernet42"})
        try:
            assert validate_in_ports(configdb, "PortChannel42") == "PortChannel42"
        finally:
            configdb.set_entry("PORTCHANNEL", "PortChannel42", None)


# ---------------------------------------------------------------------------
# add_acl_table
# ---------------------------------------------------------------------------

class TestAddTable(object):
    def test_ctrlplane_table(self, configdb):
        add_acl_table(
            configdb, None, "CLI_CP", "CTRLPLANE", "cli test", "ingress",
            "SSH", None)
        entry = configdb.get_entry("ACL_TABLE", "CLI_CP")
        assert entry["type"] == "CTRLPLANE"
        assert entry["policy_desc"] == "cli test"
        assert entry["stage"] == "ingress"
        assert entry["services"] == ["SSH"]
        assert "ports" not in entry
        configdb.set_entry("ACL_TABLE", "CLI_CP", None)

    def test_data_plane_table(self, configdb, skip_verify_ok):
        add_acl_table(
            configdb, None, "CLI_DP", "L3", "cli test", "ingress",
            None, ["Ethernet200"])
        entry = configdb.get_entry("ACL_TABLE", "CLI_DP")
        assert entry["type"] == "L3"
        assert entry["ports"] == ["Ethernet200"]
        assert "services" not in entry
        configdb.set_entry("ACL_TABLE", "CLI_DP", None)

    def test_duplicate_table_rejected(self, configdb):
        with pytest.raises(AclCliBackendError):
            add_acl_table(
                configdb, None, "DATAACL", "L3", "dup", "ingress",
                None, None)

    def test_port_conflict_rejected(self, configdb, skip_verify_ok):
        add_acl_table(
            configdb, None, "CLI_P1", "L3", "p1", "ingress",
            None, ["Ethernet200"])
        with pytest.raises(AclCliBackendError) as e:
            add_acl_table(
                configdb, None, "CLI_P2", "L3", "p2", "ingress",
                None, ["Ethernet200"])
        assert "port conflict" in str(e.value)
        configdb.set_entry("ACL_TABLE", "CLI_P1", None)

    def test_same_port_other_stage_ok(self, configdb, skip_verify_ok):
        # The same port may be bound by one table per stage: CLI_E1 owns
        # egress, CLI_E2 takes the same port on ingress.
        add_acl_table(
            configdb, None, "CLI_E1", "L3", "e1", "egress",
            None, ["Ethernet201"])
        add_acl_table(
            configdb, None, "CLI_E2", "L3", "e2", "ingress",
            None, ["Ethernet201"])
        configdb.set_entry("ACL_TABLE", "CLI_E1", None)
        configdb.set_entry("ACL_TABLE", "CLI_E2", None)

    def test_same_port_l3_and_mirror_ok(self, configdb, skip_verify_ok):
        # One port may bind an L3 table and a MIRROR table in the same
        # stage simultaneously (user decision 2026-12-15): orchagent puts
        # them into one SAI ACL table group per port+stage
        # (portsorch.cpp createBindAclTableGroup).
        add_acl_table(
            configdb, None, "CLI_MIX_L3", "L3", "mix l3", "ingress",
            None, ["Ethernet205"])
        add_acl_table(
            configdb, None, "CLI_MIX_MIRROR", "MIRROR", "mix mirror", "ingress",
            None, ["Ethernet205"])
        configdb.set_entry("ACL_TABLE", "CLI_MIX_L3", None)
        configdb.set_entry("ACL_TABLE", "CLI_MIX_MIRROR", None)

    def test_same_port_mirror_twice_rejected(self, configdb, skip_verify_ok):
        # Same-type tables still conflict on the same port+stage.
        add_acl_table(
            configdb, None, "CLI_M1", "MIRROR", "m1", "ingress",
            None, ["Ethernet206"])
        with pytest.raises(AclCliBackendError) as e:
            add_acl_table(
                configdb, None, "CLI_M2", "MIRROR", "m2", "ingress",
                None, ["Ethernet206"])
        assert "port conflict" in str(e.value)
        configdb.set_entry("ACL_TABLE", "CLI_M1", None)

    def test_all_ports_conflict(self, configdb, skip_verify_ok):
        # The mock config already binds ingress ports on L3 tables, so a
        # table without a port list must collide immediately.
        add_acl_table(
            configdb, None, "CLI_A202", "L3", "one", "ingress",
            None, ["Ethernet202"])
        with pytest.raises(AclCliBackendError) as e:
            add_acl_table(
                configdb, None, "CLI_ALL", "L3", "all", "ingress", None, None)
        assert "port conflict" in str(e.value)
        configdb.set_entry("ACL_TABLE", "CLI_A202", None)

    def test_policy_desc_length_limit(self, configdb, skip_verify_ok):
        # YANG policy_desc: 1..255 chars.
        add_acl_table(
            configdb, None, "CLI_DESC255", "L3", "d" * 255, "ingress",
            None, ["Ethernet207"])
        assert configdb.get_entry("ACL_TABLE", "CLI_DESC255")["policy_desc"] == "d" * 255
        configdb.set_entry("ACL_TABLE", "CLI_DESC255", None)
        with pytest.raises(AclCliBackendError) as e:
            add_acl_table(
                configdb, None, "CLI_DESC256", "L3", "d" * 256, "ingress",
                None, ["Ethernet208"])
        assert "255" in str(e.value)

    def test_ctrlplane_tables_never_conflict_on_ports(self, configdb, skip_verify_ok):
        # Regression: CTRLPLANE tables carry no ports and must not make
        # every data plane port look busy.
        add_acl_table(
            configdb, None, "CLI_CP2", "CTRLPLANE", "cp", "ingress",
            "SSH", None)
        add_acl_table(
            configdb, None, "CLI_DP2", "L3", "dp", "ingress",
            None, ["Ethernet204"])
        configdb.set_entry("ACL_TABLE", "CLI_CP2", None)
        configdb.set_entry("ACL_TABLE", "CLI_DP2", None)


# ---------------------------------------------------------------------------
# add_acl_rule
# ---------------------------------------------------------------------------

class TestAddRule(object):
    def test_l3_rule_written(self, configdb, skip_verify_ok):
        # No default synthesis: the CLI writes exactly what the user gave
        # (user decision 2026-12-15); missing required fields fail at the
        # orchagent/SAI level and show up in the Status column.
        add_acl_rule(
            configdb, None, "DATAACL", "CLI_RULE_1", "5000", "DROP",
            {"src_ip": "10.1.1.1"}, skip_verify=True)
        entry = configdb.get_entry("ACL_RULE", "DATAACL|CLI_RULE_1")
        assert entry == {
            "PRIORITY": "5000",
            "PACKET_ACTION": "DROP",
            "SRC_IP": "10.1.1.1",
        }
        configdb.set_entry("ACL_RULE", ("DATAACL", "CLI_RULE_1"), None)

    def test_l3_dscp_ecn_roce_rule_written(self, configdb, skip_verify_ok):
        # DSCP/ECN/RoCE/IN_PORTS are accepted on L3 (aclorch.cpp:4048-4052
        # L3 default match set); decimal RoCE input is canonicalized to the
        # YANG 0xNN/0xNN form.
        add_acl_rule(
            configdb, None, "DATAACL", "CLI_RULE_ROCE", "5010", "DROP",
            {"src_ip": "10.9.9.9", "ip_protocol": "udp", "ip_type": "ipv4any",
             "dscp": "46", "ecn": "2",
             "bth_opcode": "17/255", "aeth_syndrome": "0x1f/0xff",
             "l4_dst_port": "4791"},
            skip_verify=True)
        entry = configdb.get_entry("ACL_RULE", "DATAACL|CLI_RULE_ROCE")
        assert entry["DSCP"] == "46"
        assert entry["ECN"] == "2"
        assert entry["BTH_OPCODE"] == "0x11/0xff"
        assert entry["AETH_SYNDROME"] == "0x1f/0xff"
        configdb.set_entry("ACL_RULE", ("DATAACL", "CLI_RULE_ROCE"), None)

    def test_no_default_fields_synthesized(self, configdb, skip_verify_ok):
        # User decision 2026-12-15: no implicit ETHER_TYPE / IP_TYPE.
        # The DB entry contains exactly the user's fields; a rule that the
        # pipeline cannot program fails in orchagent/SAI and shows up in
        # the Status column of "show acl rule".
        add_acl_rule(
            configdb, None, "DATAACL", "CLI_RULE_PLAIN", "5020", "DROP",
            {"ip_protocol": "6"}, skip_verify=True)
        entry = configdb.get_entry("ACL_RULE", "DATAACL|CLI_RULE_PLAIN")
        assert entry == {
            "PRIORITY": "5020",
            "PACKET_ACTION": "DROP",
            "IP_PROTOCOL": "6",
        }
        configdb.set_entry("ACL_RULE", ("DATAACL", "CLI_RULE_PLAIN"), None)

    def test_missing_table_rejected(self, configdb):
        with pytest.raises(AclCliBackendError):
            add_acl_rule(
                configdb, None, "NO_SUCH_TABLE", "R1", "100", "DROP", {})

    def test_priority_range_boundaries(self, configdb, skip_verify_ok):
        # Both ends of the CLI range are accepted and stored verbatim.
        for rule, prio in (("CLI_R_PMIN", "0"), ("CLI_R_PMAX", "65535")):
            add_acl_rule(
                configdb, None, "DATAACL", rule, prio, "DROP",
                {"src_ip": "10.5.5.5"}, skip_verify=True)
            assert configdb.get_entry("ACL_RULE", "DATAACL|" + rule)["PRIORITY"] == prio
            configdb.set_entry("ACL_RULE", ("DATAACL", rule), None)

    def test_invalid_priority_rejected(self, configdb):
        with pytest.raises(AclCliBackendError) as e:
            add_acl_rule(
                configdb, None, "DATAACL", "CLI_R_P", "65536", "DROP", {})
        assert "0-65535" in str(e.value)
        with pytest.raises(AclCliBackendError):
            add_acl_rule(
                configdb, None, "DATAACL", "CLI_R_P", "-1", "DROP", {})
        with pytest.raises(AclCliBackendError):
            add_acl_rule(
                configdb, None, "DATAACL", "CLI_R_P", "abc", "DROP", {})

    def test_duplicate_priority_rejected(self, configdb, skip_verify_ok):
        # DATAACL|RULE_1 already uses priority 9999
        with pytest.raises(AclCliBackendError) as e:
            add_acl_rule(
                configdb, None, "DATAACL", "CLI_R_DUP", "9999", "DROP",
                {"src_ip": "10.2.2.2"})
        assert "priority" in str(e.value)
        assert configdb.get_entry("ACL_RULE", "DATAACL|CLI_R_DUP") in \
            (None, {})

    def test_same_rule_name_overwrites(self, configdb, skip_verify_ok):
        add_acl_rule(
            configdb, None, "DATAACL", "CLI_RULE_OV", "5001", "DROP",
            {"src_ip": "10.3.3.3"}, skip_verify=True)
        # Same rule name again: allowed (update, not a new priority clash)
        add_acl_rule(
            configdb, None, "DATAACL", "CLI_RULE_OV", "5001", "DROP",
            {"dst_ip": "20.3.3.3"}, skip_verify=True)
        entry = configdb.get_entry("ACL_RULE", "DATAACL|CLI_RULE_OV")
        assert entry["DST_IP"] == "20.3.3.3"
        configdb.set_entry("ACL_RULE", ("DATAACL", "CLI_RULE_OV"), None)

    def test_redirect_rule(self, configdb, skip_verify_ok):
        # orchagent redirect target is REDIRECT_ACTION.
        add_acl_rule(
            configdb, None, "DATAACL", "CLI_R_REDIR", "5002", "REDIRECT",
            {"src_ip": "10.4.4.4", "redirect_target": "10.0.0.9"},
            skip_verify=True)
        entry = configdb.get_entry("ACL_RULE", "DATAACL|CLI_R_REDIR")
        assert "PACKET_ACTION" not in entry
        assert entry["REDIRECT_ACTION"] == "10.0.0.9"
        configdb.set_entry("ACL_RULE", ("DATAACL", "CLI_R_REDIR"), None)

    def test_rule_name_length_limit(self, configdb, skip_verify_ok):
        # YANG RULE_NAME: 1..255 chars.
        add_acl_rule(
            configdb, None, "DATAACL", "R" * 255, "5006", "DROP",
            {"src_ip": "10.6.6.6"}, skip_verify=True)
        assert configdb.get_entry("ACL_RULE", "DATAACL|" + "R" * 255)
        configdb.set_entry("ACL_RULE", ("DATAACL", "R" * 255), None)
        with pytest.raises(AclCliBackendError) as e:
            add_acl_rule(
                configdb, None, "DATAACL", "R" * 256, "5007", "DROP",
                {"src_ip": "10.6.6.6"}, skip_verify=True)
        assert "255" in str(e.value)
        with pytest.raises(AclCliBackendError):
            add_acl_rule(
                configdb, None, "DATAACL", "", "5008", "DROP",
                {"src_ip": "10.6.6.6"}, skip_verify=True)

    def test_mirror_rule_requires_session(self, configdb, skip_verify_ok):
        with pytest.raises(AclCliBackendError):
            add_acl_rule(
                configdb, None, "EVERFLOW", "CLI_R_MIR", "5003", "MIRROR",
                {"mirror_ingress_action": "no_such_session"})
        add_acl_rule(
            configdb, None, "EVERFLOW", "CLI_R_MIR", "5003", "MIRROR",
            {"mirror_ingress_action": "test_session_db1"}, skip_verify=True)
        entry = configdb.get_entry("ACL_RULE", "EVERFLOW|CLI_R_MIR")
        assert entry["MIRROR_INGRESS_ACTION"] == "test_session_db1"
        configdb.set_entry("ACL_RULE", ("EVERFLOW", "CLI_R_MIR"), None)

    def test_mirror_rule_action_implied(self, configdb, skip_verify_ok):
        # ACTION may be omitted for MIRROR tables and is implied as
        # MIRROR (user decision 2026-12-15); the session argument is
        # still mandatory.
        add_acl_rule(
            configdb, None, "EVERFLOW", "CLI_R_MIR2", "5004", None,
            {"mirror_ingress_action": "test_session_db1"}, skip_verify=True)
        entry = configdb.get_entry("ACL_RULE", "EVERFLOW|CLI_R_MIR2")
        assert entry["MIRROR_INGRESS_ACTION"] == "test_session_db1"
        assert "PACKET_ACTION" not in entry
        configdb.set_entry("ACL_RULE", ("EVERFLOW", "CLI_R_MIR2"), None)

    def test_action_required_for_non_mirror_tables(self, configdb, skip_verify_ok):
        # Only MIRROR tables may omit the action (user decision 2026-12-15).
        for table in ("DATAACL", "SSH_ONLY"):
            with pytest.raises(AclCliBackendError):
                add_acl_rule(
                    configdb, None, table, "CLI_R_NOACT", "5005", None, {})

    def test_ctrlplane_rule_written(self, configdb):
        add_acl_rule(
            configdb, None, "SSH_ONLY", "CLI_CP_RULE", "5000", "ACCEPT",
            {"src_ip": "192.168.1.0/24"})
        entry = configdb.get_entry("ACL_RULE", "SSH_ONLY|CLI_CP_RULE")
        assert entry["PACKET_ACTION"] == "ACCEPT"
        assert entry["SRC_IP"] == "192.168.1.0/24"
        assert "ETHER_TYPE" not in entry
        configdb.set_entry("ACL_RULE", ("SSH_ONLY", "CLI_CP_RULE"), None)

    def test_ctrlplane_ip_protocol_rejected(self, configdb):
        # caclmgrd derives the protocol from the table services; writing
        # IP_PROTOCOL would create a "configured but ineffective" rule.
        with pytest.raises(AclCliBackendError):
            add_acl_rule(
                configdb, None, "SNMP_ACL", "CLI_CP_SNMP", "100", "ACCEPT",
                {"src_ip": "10.10.10.10/32", "ip_protocol": "17"})
        assert configdb.get_entry("ACL_RULE", "SNMP_ACL|CLI_CP_SNMP") in (None, {})

    def test_ctrlplane_version_consistency(self, configdb):
        add_acl_rule(
            configdb, None, "SSH_ONLY", "CLI_CP_V4", "5000", "ACCEPT",
            {"src_ip": "192.168.1.0/24"})
        with pytest.raises(AclCliBackendError) as e:
            add_acl_rule(
                configdb, None, "SSH_ONLY", "CLI_CP_V6", "5001", "ACCEPT",
                {"src_ip": "fd00::/64"})
        assert e.value.exit_code == EXIT_IP_VERSION_MIXED
        configdb.set_entry("ACL_RULE", ("SSH_ONLY", "CLI_CP_V4"), None)

    def test_ctrlplane_lockout_aborts(self, configdb, monkeypatch):
        monkeypatch.setenv("SSH_CONNECTION", "10.9.9.9 10.9.9.9 22 50000")
        # CLI would prompt; answer "no"
        with mock.patch.object(cli_backend.click, "confirm", return_value=False):
            with pytest.raises(AclCliBackendError) as e:
                add_acl_rule(
                    configdb, None, "SSH_ONLY", "CLI_CP_LOCK", "5000", "DROP",
                    {"src_ip": "10.9.9.9/32"})
        assert "aborted" in str(e.value)
        assert configdb.get_entry("ACL_RULE", "SSH_ONLY|CLI_CP_LOCK") in \
            (None, {})


# ---------------------------------------------------------------------------
# remove_acl_rules
# ---------------------------------------------------------------------------

class TestRemoveRules(object):
    def test_remove_single_rule(self, configdb, skip_verify_ok):
        removed = remove_acl_rules(
            configdb, None, "DATAACL", "DEFAULT_RULE")
        assert removed == ["DEFAULT_RULE"]
        assert configdb.get_entry("ACL_RULE", "DATAACL|DEFAULT_RULE") in \
            (None, {})

    def test_remove_all_rules(self, configdb, skip_verify_ok):
        removed = remove_acl_rules(configdb, None, "DATAACL", None)
        assert "DEFAULT_RULE" in removed
        assert "EVERFLOW" not in removed
        assert configdb.get_table("ACL_RULE").get(("DATAACL", "DEFAULT_RULE")) \
            is None

    def test_remove_missing_rule_rejected(self, configdb):
        with pytest.raises(AclCliBackendError):
            remove_acl_rules(configdb, None, "DATAACL", "NO_SUCH_RULE")

    def test_remove_missing_table_rejected(self, configdb):
        with pytest.raises(AclCliBackendError):
            remove_acl_rules(configdb, None, "NO_SUCH_TABLE", None)

    def test_ctrlplane_lockout_aborts(self, configdb, monkeypatch):
        add_acl_rule(
            configdb, None, "SSH_ONLY", "CLI_CP_DEL", "5000", "ACCEPT",
            {"src_ip": "192.168.1.0/24"})
        monkeypatch.setenv("SSH_CONNECTION", "192.168.1.5 192.168.1.5 22 40000")
        with mock.patch.object(cli_backend.click, "confirm", return_value=False):
            with pytest.raises(AclCliBackendError) as e:
                remove_acl_rules(configdb, None, "SSH_ONLY", "CLI_CP_DEL")
        assert "aborted" in str(e.value)
        # The rule survives because the user aborted
        assert configdb.get_entry("ACL_RULE", "SSH_ONLY|CLI_CP_DEL") is not None
        configdb.set_entry("ACL_RULE", ("SSH_ONLY", "CLI_CP_DEL"), None)


# ---------------------------------------------------------------------------
# ICMPv6 / IPv4-only / MIRROR stage constraints
# ---------------------------------------------------------------------------

class TestIpVersionMapping(object):
    MIRROR = {"type": "MIRROR", "stage": "ingress"}

    def test_icmp_v6_fields(self):
        fields = validate_rule(
            "MIRROR", self.MIRROR, "MIRROR",
            {"mirror_ingress_action": "s1", "src_ip": "2001:db8::1/128",
             "icmp_type": "8", "icmp_code": "0"})
        assert "ICMPV6_TYPE" in fields and "ICMP_TYPE" not in fields
        assert "ICMPV6_CODE" in fields and "ICMP_CODE" not in fields
        assert fields["ICMPV6_TYPE"] == "8"

    def test_icmp_protocol_58_maps_v6(self):
        fields = validate_rule(
            "MIRROR", self.MIRROR, "MIRROR",
            {"mirror_ingress_action": "s1", "ip_protocol": "58",
             "icmp_type": "128"})
        assert fields["ICMPV6_TYPE"] == "128"
        assert "ICMP_TYPE" not in fields

    def test_icmp_v4_fields(self):
        fields = validate_rule(
            "L3", {"type": "L3"}, "DROP",
            {"ip_protocol": "1", "icmp_type": "8", "icmp_code": "0"})
        assert fields["ICMP_TYPE"] == "8"
        assert fields["ICMP_CODE"] == "0"

    def test_icmp_without_protocol_allowed(self):
        # No --ip-protocol forced (user decision 2026-12-16); v4 fields stay
        # as-is, a v6 address still maps to ICMPV6_*.
        fields = validate_rule(
            "L3", {"type": "L3"}, "DROP", {"icmp_type": "8", "icmp_code": "0"})
        assert fields["ICMP_TYPE"] == "8"
        assert fields["ICMP_CODE"] == "0"
        assert "IP_PROTOCOL" not in fields
        fields = validate_rule(
            "MIRROR", self.MIRROR, "MIRROR",
            {"mirror_ingress_action": "s1", "src_ip": "2001:db8::1/128",
             "icmp_type": "128"})
        assert fields["ICMPV6_TYPE"] == "128"

    def test_l3_rejects_ipv6(self):
        for options in ({"src_ip": "2001:db8::1/128"},
                        {"dst_ip": "fd00::/64"},
                        {"ip_protocol": "58", "icmp_type": "128"}):
            with pytest.raises(AclCliBackendError):
                validate_rule("L3", {"type": "L3"}, "DROP", options)

    def test_rule_mixed_v4_v6_rejected(self):
        with pytest.raises(AclCliBackendError) as e:
            validate_rule(
                "MIRROR", self.MIRROR, "MIRROR",
                {"mirror_ingress_action": "s1", "src_ip": "10.0.0.1/32",
                 "dst_ip": "2001:db8::1/128"})
        assert e.value.exit_code == EXIT_IP_VERSION_MIXED

    def test_mirror_egress_rejects_mirror_action(self):
        with pytest.raises(AclCliBackendError):
            validate_rule(
                "MIRROR", {"type": "MIRROR", "stage": "egress"}, "MIRROR",
                {"mirror_ingress_action": "s1"})


# ---------------------------------------------------------------------------
# CTRLPLANE effective-table warning and table removal
# ---------------------------------------------------------------------------

class TestCtrlplaneEffectiveWarning(object):
    def test_warns_without_ip_rule(self, capsys):
        assert not check_ctrlplane_table_effective({"R1": {"PACKET_ACTION": "ACCEPT"}})
        assert "skip the whole table" in capsys.readouterr().err

    def test_no_warning_with_ip_rule(self, capsys):
        assert check_ctrlplane_table_effective({"R1": {"SRC_IP": "10.0.0.1"}})
        assert capsys.readouterr().err == ""


class TestRemoveTable(object):
    def test_missing_table_rejected(self, configdb):
        with pytest.raises(AclCliBackendError):
            remove_acl_table(configdb, None, "NO_SUCH_TABLE")

    def test_data_plane_cascade(self, configdb, skip_verify_ok):
        add_acl_table(configdb, None, "CLI_RM_TBL", "L3", "rm", "ingress", None, ["Ethernet210"])
        add_acl_rule(configdb, None, "CLI_RM_TBL", "R1", "5000", "DROP",
                     {"src_ip": "10.1.1.1"}, skip_verify=True)
        add_acl_rule(configdb, None, "CLI_RM_TBL", "R2", "5001", "DROP",
                     {"src_ip": "10.1.1.2"}, skip_verify=True)
        removed = remove_acl_table(configdb, None, "CLI_RM_TBL")
        assert sorted(removed) == ["R1", "R2"]
        assert configdb.get_entry("ACL_TABLE", "CLI_RM_TBL") in (None, {})
        assert configdb.get_entry("ACL_RULE", "CLI_RM_TBL|R1") in (None, {})

    def test_ctrlplane_lockout_aborts(self, configdb, monkeypatch):
        add_acl_rule(configdb, None, "SSH_ONLY", "CLI_CP_RM", "5000", "ACCEPT",
                     {"src_ip": "192.168.1.0/24"})
        monkeypatch.setenv("SSH_CONNECTION", "192.168.1.5 192.168.1.5 22 40000")
        with mock.patch.object(cli_backend.click, "confirm", return_value=False):
            with pytest.raises(AclCliBackendError):
                remove_acl_table(configdb, None, "SSH_ONLY")
        assert configdb.get_entry("ACL_TABLE", "SSH_ONLY") is not None
        configdb.set_entry("ACL_RULE", ("SSH_ONLY", "CLI_CP_RM"), None)

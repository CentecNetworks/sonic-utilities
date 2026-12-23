import pytest
from unittest import mock

from click.testing import CliRunner

from utilities_common.db import Db
from utilities_common.cli import is_valid_arp2host_interface

import config.main as config
import show.main as show

runner = CliRunner()


def yang_validation_disabled():
    return mock.patch(
        "validated_config_db_connector.device_info.is_yang_config_validation_enabled",
        mock.Mock(return_value=False))


@pytest.fixture(scope="module")
def db():
    return Db()


@pytest.fixture
def config_obj(db):
    return {"config_db": db.cfgdb}


class TestIsValidArp2hostInterface:

    def test_ethernet_interface(self, db):
        assert is_valid_arp2host_interface(db.cfgdb, "Ethernet0") == \
            ("Ethernet0", "INTERFACE")

    def test_ethernet_alias_normalized(self, db):
        # PORT|Ethernet0 alias is "etp1" in mock_tables
        assert is_valid_arp2host_interface(db.cfgdb, "etp1") == \
            ("Ethernet0", "INTERFACE")

    def test_portchannel_interface(self, db):
        assert is_valid_arp2host_interface(db.cfgdb, "PortChannel0001") == \
            ("PortChannel0001", "PORTCHANNEL_INTERFACE")

    def test_portchannel_without_ip_rejected(self, db):
        # PortChannel1001: no PORTCHANNEL_INTERFACE entry (L2-only LAG)
        with pytest.raises(ValueError) as e:
            is_valid_arp2host_interface(db.cfgdb, "PortChannel1001")
        assert "is not a router interface" in str(e.value)

    def test_ethernet_without_ip_rejected(self, db):
        # Ethernet20 is not a member of anything and has no INTERFACE entry
        with pytest.raises(ValueError) as e:
            is_valid_arp2host_interface(db.cfgdb, "Ethernet20")
        assert "is not a router interface" in str(e.value)

    def test_vlan_interface(self, db):
        assert is_valid_arp2host_interface(db.cfgdb, "Vlan1000") == \
            ("Vlan1000", "VLAN_INTERFACE")

    def test_vlan_member_rejected(self, db):
        # Ethernet4 is a member of Vlan1000 in mock_tables
        with pytest.raises(ValueError) as e:
            is_valid_arp2host_interface(db.cfgdb, "Ethernet4")
        assert "is not a router interface" in str(e.value)

    def test_portchannel_member_rejected(self, db):
        # Ethernet112 is a member of PortChannel0001 in mock_tables
        with pytest.raises(ValueError) as e:
            is_valid_arp2host_interface(db.cfgdb, "Ethernet112")
        assert "is not a router interface" in str(e.value)

    def test_unknown_interface_rejected(self, db):
        with pytest.raises(ValueError):
            is_valid_arp2host_interface(db.cfgdb, "Ethernet999")

    def test_vlan_without_vlan_interface_entry_rejected(self, db):
        # Vlan4000 exists in VLAN but has no VLAN_INTERFACE entry
        with pytest.raises(ValueError):
            is_valid_arp2host_interface(db.cfgdb, "Vlan4000")

    def test_loopback_rejected(self, db):
        db.cfgdb.set_entry("LOOPBACK_INTERFACE", "Loopback0", {"NULL": "NULL"})
        try:
            with pytest.raises(ValueError):
                is_valid_arp2host_interface(db.cfgdb, "Loopback0")
        finally:
            db.cfgdb.set_entry("LOOPBACK_INTERFACE", "Loopback0", None)


class TestConfigArp2hostCommand:

    def test_enable_ethernet(self, db, config_obj):
        snapshot = db.cfgdb.get_entry("INTERFACE", "Ethernet0")
        try:
            with yang_validation_disabled():
                result = runner.invoke(
                    config.config.commands["interface"].commands["arp2host"],
                    ["Ethernet0", "enable"], obj=config_obj)
            assert result.exit_code == 0, result.output
            assert db.get_data("INTERFACE", "Ethernet0")["arp2host"] == "enable"
        finally:
            db.cfgdb.set_entry("INTERFACE", "Ethernet0", None)
            if snapshot:
                db.cfgdb.set_entry("INTERFACE", "Ethernet0", snapshot)

    def test_disable_vlan(self, db, config_obj):
        snapshot = db.cfgdb.get_entry("VLAN_INTERFACE", "Vlan1000")
        try:
            db.cfgdb.set_entry("VLAN_INTERFACE", "Vlan1000", {"arp2host": "enable"})
            with yang_validation_disabled():
                result = runner.invoke(
                    config.config.commands["interface"].commands["arp2host"],
                    ["Vlan1000", "disable"], obj=config_obj)
            assert result.exit_code == 0, result.output
            assert db.get_data("VLAN_INTERFACE", "Vlan1000")["arp2host"] == "disable"
        finally:
            db.cfgdb.set_entry("VLAN_INTERFACE", "Vlan1000", None)
            if snapshot:
                db.cfgdb.set_entry("VLAN_INTERFACE", "Vlan1000", snapshot)

    def test_alias_enable_writes_canonical_key(self, db, config_obj):
        snapshot = db.cfgdb.get_entry("INTERFACE", "Ethernet0")
        try:
            with mock.patch("config.main.clicommon.get_interface_naming_mode",
                            return_value="alias"), \
                    yang_validation_disabled():
                result = runner.invoke(
                    config.config.commands["interface"].commands["arp2host"],
                    ["etp1", "enable"], obj=config_obj)
            assert result.exit_code == 0, result.output
            # The canonical name is written, never the alias
            assert db.get_data("INTERFACE", "Ethernet0")["arp2host"] == "enable"
        finally:
            db.cfgdb.set_entry("INTERFACE", "Ethernet0", None)
            if snapshot:
                db.cfgdb.set_entry("INTERFACE", "Ethernet0", snapshot)

    def test_vlan_member_rejected(self, db, config_obj):
        with yang_validation_disabled():
            result = runner.invoke(
                config.config.commands["interface"].commands["arp2host"],
                ["Ethernet4", "enable"], obj=config_obj)
        assert result.exit_code != 0
        assert "is not a router interface" in result.output
        assert db.get_data("INTERFACE", "Ethernet4") is None

    def test_portchannel_member_rejected(self, db, config_obj):
        with yang_validation_disabled():
            result = runner.invoke(
                config.config.commands["interface"].commands["arp2host"],
                ["Ethernet112", "enable"], obj=config_obj)
        assert result.exit_code != 0
        assert "is not a router interface" in result.output
        assert db.get_data("INTERFACE", "Ethernet112") is None

    def test_portchannel_without_ip_rejected(self, db, config_obj):
        # No PORTCHANNEL_INTERFACE entry (no IP) -> reject, no ghost entry
        with yang_validation_disabled():
            result = runner.invoke(
                config.config.commands["interface"].commands["arp2host"],
                ["PortChannel1001", "enable"], obj=config_obj)
        assert result.exit_code != 0
        assert "is not a router interface" in result.output
        assert db.get_data("PORTCHANNEL_INTERFACE", "PortChannel1001") is None

    def test_unknown_interface_rejected(self, db, config_obj):
        with yang_validation_disabled():
            result = runner.invoke(
                config.config.commands["interface"].commands["arp2host"],
                ["Ethernet999", "enable"], obj=config_obj)
        assert result.exit_code != 0
        assert "is not a router interface" in result.output

    def test_invalid_state_rejected_by_click(self, db, config_obj):
        result = runner.invoke(
            config.config.commands["interface"].commands["arp2host"],
            ["Ethernet0", "enablee"], obj=config_obj)
        assert result.exit_code != 0


class TestShowArp2hostCommand:

    @mock.patch("show.main.run_command")
    @mock.patch("show.main.bgp_util.get_vtysh_shell_cmd",
                mock.Mock(return_value="/usr/local/bin/vtysh"))
    def test_show_ip_arp2host(self, run_command):
        result = runner.invoke(show.cli.commands["ip"].commands["arp2host"], [])
        assert result.exit_code == 0, result.output
        run_command.assert_called_once_with(
            ["sudo", "/usr/local/bin/vtysh", "-c", "show ip route table 200"])


class TestShowInterfacesArp2hostStatus:

    @pytest.fixture(autouse=True)
    def mock_show_config_db(self, db):
        # get_table delegates to db.cfgdb (mock redis store is per-connection)
        with mock.patch("show.interfaces.ConfigDBConnector") as mock_cls:
            mock_cls.return_value.connect.return_value = None
            mock_cls.return_value.get_table.side_effect = db.cfgdb.get_table
            yield

    def test_status_configured(self, db):
        snapshot = db.cfgdb.get_entry("INTERFACE", "Ethernet0")
        try:
            db.cfgdb.set_entry("INTERFACE", "Ethernet0", {"arp2host": "enable"})
            result = runner.invoke(
                show.cli.commands["interfaces"].commands["arp2host"].commands["status"], [])
            assert result.exit_code == 0, result.output
            assert "Ethernet0" in result.output
            assert "enable" in result.output
        finally:
            db.cfgdb.set_entry("INTERFACE", "Ethernet0", None)
            if snapshot:
                db.cfgdb.set_entry("INTERFACE", "Ethernet0", snapshot)

    def test_status_disable_shown(self, db):
        # Use a fresh interface row: created and removed in this test only
        try:
            db.cfgdb.set_entry("INTERFACE", "Ethernet100", {"arp2host": "disable"})
            result = runner.invoke(
                show.cli.commands["interfaces"].commands["arp2host"].commands["status"], [])
            assert result.exit_code == 0, result.output
            assert "Ethernet100" in result.output
            assert "disable" in result.output
        finally:
            db.cfgdb.set_entry("INTERFACE", "Ethernet100", None)

    def test_status_portchannel(self, db):
        pc_snap = db.cfgdb.get_entry("PORTCHANNEL_INTERFACE", "PortChannel0001")
        try:
            db.cfgdb.set_entry("PORTCHANNEL_INTERFACE", "PortChannel0001",
                               {"arp2host": "enable"})
            result = runner.invoke(
                show.cli.commands["interfaces"].commands["arp2host"].commands["status"], [])
            assert result.exit_code == 0, result.output
            assert "PortChannel0001" in result.output
            assert "enable" in result.output
        finally:
            db.cfgdb.set_entry("PORTCHANNEL_INTERFACE", "PortChannel0001", None)
            if pc_snap:
                db.cfgdb.set_entry("PORTCHANNEL_INTERFACE", "PortChannel0001", pc_snap)

    def test_status_vlan(self, db):
        vl_snap = db.cfgdb.get_entry("VLAN_INTERFACE", "Vlan2000")
        try:
            db.cfgdb.set_entry("VLAN_INTERFACE", "Vlan2000",
                               {"arp2host": "disable"})
            result = runner.invoke(
                show.cli.commands["interfaces"].commands["arp2host"].commands["status"], [])
            assert result.exit_code == 0, result.output
            assert "Vlan2000" in result.output
            assert "disable" in result.output
        finally:
            db.cfgdb.set_entry("VLAN_INTERFACE", "Vlan2000", None)
            if vl_snap:
                db.cfgdb.set_entry("VLAN_INTERFACE", "Vlan2000", vl_snap)

    def test_status_all_three_tables(self, db):
        eth_snap = db.cfgdb.get_entry("INTERFACE", "Ethernet0")
        pc_snap = db.cfgdb.get_entry("PORTCHANNEL_INTERFACE", "PortChannel0001")
        vl_snap = db.cfgdb.get_entry("VLAN_INTERFACE", "Vlan2000")
        try:
            db.cfgdb.set_entry("INTERFACE", "Ethernet0", {"arp2host": "enable"})
            db.cfgdb.set_entry("PORTCHANNEL_INTERFACE", "PortChannel0001",
                               {"arp2host": "enable"})
            db.cfgdb.set_entry("VLAN_INTERFACE", "Vlan2000",
                               {"arp2host": "disable"})
            result = runner.invoke(
                show.cli.commands["interfaces"].commands["arp2host"].commands["status"], [])
            assert result.exit_code == 0, result.output
            assert "Ethernet0" in result.output
            assert "PortChannel0001" in result.output
            assert "Vlan2000" in result.output
            assert "enable" in result.output
            assert "disable" in result.output
        finally:
            db.cfgdb.set_entry("INTERFACE", "Ethernet0", None)
            if eth_snap:
                db.cfgdb.set_entry("INTERFACE", "Ethernet0", eth_snap)
            db.cfgdb.set_entry("PORTCHANNEL_INTERFACE", "PortChannel0001", None)
            if pc_snap:
                db.cfgdb.set_entry("PORTCHANNEL_INTERFACE", "PortChannel0001", pc_snap)
            db.cfgdb.set_entry("VLAN_INTERFACE", "Vlan2000", None)
            if vl_snap:
                db.cfgdb.set_entry("VLAN_INTERFACE", "Vlan2000", vl_snap)

    def test_status_unconfigured_shows_disable(self, db):
        # Interfaces without the arp2host field show as disable
        result = runner.invoke(
            show.cli.commands["interfaces"].commands["arp2host"].commands["status"], [])
        assert result.exit_code == 0, result.output
        assert "Ethernet40" in result.output
        assert "PortChannel0004" in result.output
        assert "Vlan3000" in result.output
        assert "disable" in result.output

    def test_status_ignores_ip_prefix_rows(self, db):
        # INTERFACE|Ethernet0|14.14.0.1/24 must not appear as an interface row
        result = runner.invoke(
            show.cli.commands["interfaces"].commands["arp2host"].commands["status"], [])
        assert "14.14.0.1/24" not in result.output

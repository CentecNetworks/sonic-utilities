import os
from unittest.mock import patch

import pytest
from click.testing import CliRunner

import config.main as config

from .mock_tables import dbconnector  # noqa: F401


class TestLldpCli:
    @classmethod
    def setup_class(cls):
        os.environ["UTILITIES_UNIT_TESTING"] = "1"
        cls.runner = CliRunner()

    @classmethod
    def teardown_class(cls):
        os.environ["UTILITIES_UNIT_TESTING"] = "0"

    def invoke(self, *args):
        with patch("config.main.os.geteuid", return_value=0):
            return self.runner.invoke(config.config, ["lldp"] + list(args))

    def test_disable_only_writes_config_db(self):
        with patch("config.lldp.write_entry") as mock_write:
            result = self.invoke("disable")

        assert result.exit_code == 0, result.output
        mock_write.assert_called_once()
        _, table, key, old, new = mock_write.call_args.args
        assert (table, key) == ("LLDP", "GLOBAL")
        assert new["enabled"] == "false"
        # Mode is preserved so that re-enabling restores the operator's choice.
        assert new["mode"] == old["mode"]

    @pytest.mark.parametrize("option,value", [
        ("hello-time", "4"),
        ("hello-time", "255"),
        ("multiplier", "0"),
        ("multiplier", "11"),
    ])
    def test_out_of_range_values_are_rejected_without_db_write(self, option, value):
        with patch("config.lldp.write_entry") as mock_write:
            result = self.invoke(option, value)

        assert result.exit_code != 0
        assert "Error:" in result.output
        mock_write.assert_not_called()

    @pytest.mark.parametrize("command", ["hello-time", "multiplier"])
    def test_timer_default_keyword_is_rejected(self, command):
        # Timers have no 'default' keyword: the defaults (hello-time 30,
        # multiplier 4) are documented in the command help, and configuring
        # those values explicitly is equivalent. 'default' is just invalid.
        with patch("config.lldp.write_entry") as mock_write:
            result = self.invoke(command, "default")

        assert result.exit_code != 0
        assert "Error:" in result.output
        mock_write.assert_not_called()

    def test_tlv_suppression_field_is_inverted_by_lldpmgrd(self):
        with patch("config.lldp.write_entry") as mock_write:
            result = self.invoke("suppress-tlv", "mgmt-address", "enable")

        assert result.exit_code == 0, result.output
        new = mock_write.call_args.args[4]
        assert new["supp_mgmt_address_tlv"] == "true"

        with patch("config.lldp.write_entry") as mock_write:
            result = self.invoke("suppress-tlv", "mgmt-address", "default")

        assert result.exit_code == 0, result.output
        assert "supp_mgmt_address_tlv" not in mock_write.call_args.args[4]

    def test_port_disable_and_missing_port(self):
        with patch("config.lldp.write_entry") as mock_write:
            result = self.invoke("interface", "Ethernet0", "disable")

        assert result.exit_code == 0, result.output
        _, table, key, old, new = mock_write.call_args.args
        assert (table, key) == ("LLDP_PORT", "Ethernet0")
        assert new["enabled"] == "false"
        # Mode is preserved so that re-enabling restores the operator's choice.
        assert new["mode"] == old["mode"]

        with patch("config.lldp.write_entry") as mock_write:
            result = self.invoke("interface", "Ethernet999", "disable")

        assert result.exit_code != 0
        assert "does not exist" in result.output
        mock_write.assert_not_called()

    def test_port_enable_preserves_mode(self):
        # Regression: 'interface enable' must not wipe a configured mode.
        # disable -> enable keeps rx-only instead of resetting to rx-and-tx.
        with patch("config.lldp.read_port",
                   return_value={"enabled": "false", "mode": "RECEIVE"}), \
                patch("config.lldp.write_entry") as mock_write:
            result = self.invoke("interface", "Ethernet0", "enable")

        assert result.exit_code == 0, result.output
        _, table, key, old, new = mock_write.call_args.args
        assert (table, key) == ("LLDP_PORT", "Ethernet0")
        assert new["enabled"] == "true"
        assert new["mode"] == old["mode"] == "RECEIVE"

    def test_port_enable_no_write_when_unchanged(self):
        with patch("config.lldp.write_entry") as mock_write:
            result = self.invoke("interface", "Ethernet0", "enable")

        # Mock sample LLDP_PORT|Ethernet0 is already enabled rx-only.
        assert result.exit_code == 0, result.output
        mock_write.assert_not_called()

    def test_port_mode_rx_and_tx_clears_mode_field(self):
        with patch("config.lldp.write_entry") as mock_write:
            result = self.invoke("interface", "Ethernet0", "mode", "rx-and-tx")

        assert result.exit_code == 0, result.output
        _, table, key, old, new = mock_write.call_args.args
        assert (table, key) == ("LLDP_PORT", "Ethernet0")
        assert "mode" in old
        # Explicit rx-and-tx intentionally deletes the mode field.
        assert "mode" not in new

    def test_config_db_failure_is_reported(self):
        with patch("config.lldp.write_entry", side_effect=Exception("db down")):
            result = self.invoke("disable")

        assert result.exit_code != 0
        assert "db down" in result.output

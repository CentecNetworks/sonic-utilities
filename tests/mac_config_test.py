import pytest
from click.testing import CliRunner
from unittest.mock import Mock, patch

import config.main as config
from config.plugins.mac import (
    CFG_SWITCH_TABLE_NAME,
    CFG_SWITCH_KEY,
    CFG_SWITCH_FDB_AGING_TIME,
    FDB_AGING_TIME_MIN,
    FDB_AGING_TIME_MAX,
)


@pytest.fixture
def mock_db():
    """Fixture to mock the ConfigDBConnector used by config.plugins.mac."""
    with patch('config.plugins.mac.ConfigDBConnector') as mock_db_class:
        mock_db_instance = Mock()
        mock_db_class.return_value = mock_db_instance
        yield mock_db_instance


@pytest.fixture
def cli_runner():
    return CliRunner()


class TestMacAgingTime:
    def invoke_aging_time(self, cli_runner, value):
        return cli_runner.invoke(
            config.config.commands["mac"].commands["aging-time"],
            [str(value)]
        )

    @pytest.mark.parametrize("value", [
        FDB_AGING_TIME_MIN,                                # 0 disables aging
        FDB_AGING_TIME_MAX,
        (FDB_AGING_TIME_MIN + FDB_AGING_TIME_MAX) // 2,
        600,
    ])
    def test_valid_aging_time_written_to_config_db(self, value, cli_runner, mock_db):
        """A legal value is written to CONFIG_DB SWITCH|switch as a string."""
        result = self.invoke_aging_time(cli_runner, value)
        assert result.exit_code == 0
        mock_db.mod_entry.assert_called_once_with(
            CFG_SWITCH_TABLE_NAME,
            CFG_SWITCH_KEY,
            {CFG_SWITCH_FDB_AGING_TIME: str(value)}
        )
        assert "FDB aging time set to {} seconds".format(value) in result.output

    @pytest.mark.parametrize("value", [
        FDB_AGING_TIME_MAX + 1,
        -1,
        -100,
    ])
    def test_out_of_range_rejected(self, value, cli_runner, mock_db):
        """Out of range values are rejected by click with no DB write."""
        result = self.invoke_aging_time(cli_runner, value)
        assert result.exit_code != 0
        assert not mock_db.mod_entry.called

    @pytest.mark.parametrize("value", ["abc", "60.5", "", "1e3", "0x10"])
    def test_non_integer_rejected(self, value, cli_runner, mock_db):
        """Non-integer inputs are rejected by click with no DB write."""
        result = self.invoke_aging_time(cli_runner, value)
        assert result.exit_code != 0
        assert not mock_db.mod_entry.called

    def test_existing_switch_entry_fields_preserved(self, cli_runner, mock_db):
        """The write path uses mod_entry so existing SWITCH|switch fields survive.

        Simulates an existing entry with switch_id/switch_type and verifies the
        underlying merge only patches the fdb_aging_time field.
        """
        existing = {"switch_id": "0", "switch_type": "chassis", "mac": "20:03:04:05:06:00"}

        # Side effect emulating mod_entry: merge the field into the entry.
        def mod_entry_side_effect(table, key, field_values):
            existing.update(field_values)
        mock_db.mod_entry.side_effect = mod_entry_side_effect

        result = self.invoke_aging_time(cli_runner, 600)
        assert result.exit_code == 0

        assert existing == {
            "switch_id": "0",
            "switch_type": "chassis",
            "mac": "20:03:04:05:06:00",
            "fdb_aging_time": "600",
        }

    def test_db_connect_failure_propagates(self, cli_runner, mock_db):
        """A DB connection failure surfaces as a non-zero exit."""
        mock_db.connect.side_effect = RuntimeError("Connection failed")
        result = self.invoke_aging_time(cli_runner, 60)
        assert result.exit_code != 0
        assert not mock_db.mod_entry.called


def test_mac_group_registered():
    """The 'mac' command group is registered in the config CLI root."""
    assert "mac" in config.config.commands

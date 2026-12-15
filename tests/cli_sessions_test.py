from unittest import mock
import re

from click.testing import CliRunner

import config.main as config
import show.main as show
from utilities_common.db import Db


class TestCliSessionsCommands:
    def test_config_command(self):
        runner = CliRunner()

        db = Db()

        result = runner.invoke(config.config.commands['serial_console'].commands['sysrq-capabilities'],
                               ['enabled'], obj=db)
        assert result.exit_code == 0

        result = runner.invoke(config.config.commands['serial_console'].commands['inactivity-timeout'],
                               ['180'], obj=db)
        assert result.exit_code == 0

        result = runner.invoke(show.cli.commands['serial_console'], obj=db)
        assert result.exit_code == 0

        result = runner.invoke(config.config.commands['ssh'].commands['inactivity-timeout'], ['190'], obj=db)
        assert result.exit_code == 0

        result = runner.invoke(config.config.commands['ssh'].commands['max-sessions'], ['60'], obj=db)
        assert result.exit_code == 0

        result = runner.invoke(show.cli.commands['ssh'], obj=db)
        assert result.exit_code == 0

    def test_show_ssh_configured_values(self):
        runner = CliRunner()

        db = Db()
        db.cfgdb = mock.MagicMock()
        db.cfgdb.get_entry.return_value = {'inactivity_timeout': '190', 'max_sessions': '60'}

        result = runner.invoke(show.cli.commands['ssh'], obj=db)
        assert result.exit_code == 0
        # inactivity_timeout is displayed in minutes, matching the unit
        # taken by `config ssh inactivity-timeout`
        assert '190' in result.output
        assert '60' in result.output
        # values are left-aligned in their columns (colalign), also when
        # only plain numbers are shown
        assert any(re.match(r'^190\s+60\s*$', line) for line in result.output.splitlines())

    def test_show_ssh_default_values(self):
        runner = CliRunner()

        db = Db()
        db.cfgdb = mock.MagicMock()
        db.cfgdb.get_entry.return_value = {}

        result = runner.invoke(show.cli.commands['ssh'], obj=db)
        assert result.exit_code == 0
        # 5 min default per sonic-ssh-server.yang (= ClientAliveInterval 300
        # shipped in sshd_config by build_debian.sh)
        assert '5 <default>' in result.output
        assert '0 <default>' in result.output

    def test_show_ssh_value_set_back_to_default_shows_default(self):
        runner = CliRunner()

        db = Db()
        db.cfgdb = mock.MagicMock()
        # fields present after e.g. `config ssh max-sessions 3` followed by
        # `config ssh max-sessions 0`: value equals the default, which is
        # indistinguishable in effect from an unset field
        db.cfgdb.get_entry.return_value = {'inactivity_timeout': '5', 'max_sessions': '0'}

        result = runner.invoke(show.cli.commands['ssh'], obj=db)
        assert result.exit_code == 0
        assert '5 <default>' in result.output
        assert '0 <default>' in result.output
        assert any(re.match(r'^5 <default>\s+0 <default>\s*$', line)
                   for line in result.output.splitlines())

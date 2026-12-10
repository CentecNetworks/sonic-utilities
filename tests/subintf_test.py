import os
import traceback

from click.testing import CliRunner

import config.main as config
import show.main as show
from utilities_common.db import Db

SUB_INTF_ON_LAG_MEMBER_ERR="""\
Usage: add [OPTIONS] <subinterface_name> <vid>
Try 'add --help' for help.

Error: Ethernet32 is configured as a member of portchannel. Cannot configure subinterface
"""

class TestSubinterface(object):
    @classmethod
    def setup_class(cls):
        os.environ['UTILITIES_UNIT_TESTING'] = "1"
        print("SETUP")

    def test_add_del_subintf_short_name(self):
        runner = CliRunner()
        db = Db()
        obj = {'db':db.cfgdb}

        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Eth0.102", "1002"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Eth0.102') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.102']['vlan'] == '1002'
        assert db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.102']['admin_status'] == 'up'

        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Po0004.104", "1004"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Po0004.104') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Po0004.104']['vlan'] == '1004'
        assert db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Po0004.104']['admin_status'] == 'up'

        result = runner.invoke(config.config.commands["subinterface"].commands["del"], ["Eth0.102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Eth0.102') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

        result = runner.invoke(config.config.commands["subinterface"].commands["del"], ["Po0004.104"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Po0004.104') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_add_del_subintf_with_long_name(self):
        runner = CliRunner()
        db = Db()
        obj = {'db':db.cfgdb}

        # A new long name subinterface is stored under its short name.
        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Ethernet0.102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert "Ethernet0.102 -> Eth0.102" in result.output
        assert ('Eth0.102') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.102']['admin_status'] == 'up'
        assert db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.102']['vlan'] == '102'
        assert ('Ethernet0.102') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

        # Deleting through the long name resolves to the existing short row.
        result = runner.invoke(config.config.commands["subinterface"].commands["del"], ["Ethernet0.102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Ethernet0.102') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert ('Eth0.102') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_add_existing_subintf_again(self):
        runner = CliRunner()
        db = Db()
        obj = {'db':db.cfgdb}

        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Ethernet0.102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Eth0.102') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.102']['admin_status'] == 'up'

        #Check if same long format subintf creation is rejected
        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Ethernet0.102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert "already exists" in result.output

        #Check if same short format subintf creation with same encap vlan is rejected
        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Eth0.1002", "102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert ('Eth0.1002') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

        # A long name that exceeds 15 characters is stored under its short name.
        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["PortChannel0002.100"],
                               obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert "PortChannel0002.100 -> Po0002.100" in result.output
        assert ('Po0002.100') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Po0002.100']['vlan'] == '100'
        assert ('PortChannel0002.100') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_delete_non_existing_subintf(self):
        runner = CliRunner()
        db = Db()
        obj = {'db':db.cfgdb}

        result = runner.invoke(config.config.commands["subinterface"].commands["del"], ["Ethernet0.102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code != 0

        result = runner.invoke(config.config.commands["subinterface"].commands["del"], ["Eth0.102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code != 0

        result = runner.invoke(config.config.commands["subinterface"].commands["del"], ["PortChannel0004.104"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code != 0

        result = runner.invoke(config.config.commands["subinterface"].commands["del"], ["Po0004.104"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code != 0

    def test_invalid_subintf_creation(self):
        runner = CliRunner()
        db = Db()
        obj = {'db':db.cfgdb}

        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Ethernet1000.102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code != 0

        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["PortChannel0008.102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code != 0

        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Ethe0.102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code != 0

        #Short format subintf without encap vlan should be rejected
        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Eth0.102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code != 0

        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Po0004.102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code != 0

    def test_subintf_creation_on_lag_member(self):
        runner = CliRunner()
        db = Db()
        obj = {'db':db.cfgdb}

        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Ethernet32.10"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert(result.output == SUB_INTF_ON_LAG_MEMBER_ERR)

        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Eth32.20"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert(result.output == SUB_INTF_ON_LAG_MEMBER_ERR)

    def test_subintf_vrf_bind_unbind(self):
        runner = CliRunner()
        db = Db()
        obj = {'db':db.cfgdb}

        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Eth0.102", "102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Eth0.102') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.102']['admin_status'] == 'up'

        expected_output_bind = "Interface Eth0.102 IP disabled and address(es) removed due to binding VRF Vrf1.\n"
        vrf_obj = {'config_db':db.cfgdb, 'namespace':db.db.namespace}
        result = runner.invoke(config.config.commands["interface"].commands["vrf"].commands["bind"], ["Eth0.102", "Vrf1"], obj=vrf_obj)
        assert result.exit_code == 0
        assert ('Vrf1') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.102']['vrf_name']
        assert result.output == expected_output_bind

        expected_output_unbind = "Interface Eth0.102 IP disabled and address(es) removed due to unbinding VRF.\n"
        result = runner.invoke(config.config.commands["interface"].commands["vrf"].commands["unbind"], ["Eth0.102"], obj=vrf_obj)
        assert result.exit_code == 0
        assert ('vrf_name') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.102']
        assert result.output == expected_output_unbind

        result = runner.invoke(config.config.commands["subinterface"].commands["del"], ["Eth0.102"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Eth0.102') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

        #shut name subintf vrf bind unbind check
        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Eth0.1002", "2002"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Eth0.1002') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

        expected_output_bind = "Interface Eth0.1002 IP disabled and address(es) removed due to binding VRF Vrf1.\n"
        result = runner.invoke(config.config.commands["interface"].commands["vrf"].commands["bind"], ["Eth0.1002", "Vrf1"], obj=vrf_obj)
        assert result.exit_code == 0
        assert ('Vrf1') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.1002']['vrf_name']
        assert result.output == expected_output_bind

        expected_output_unbind = "Interface Eth0.1002 IP disabled and address(es) removed due to unbinding VRF.\n"
        result = runner.invoke(config.config.commands["interface"].commands["vrf"].commands["unbind"], ["Eth0.1002"], obj=vrf_obj)
        assert result.exit_code == 0
        assert ('vrf_name') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.1002']
        assert result.output == expected_output_unbind

        result = runner.invoke(config.config.commands["subinterface"].commands["del"], ["Eth0.1002"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Eth0.1002') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

        #Po subintf vrf bind unbind check
        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Po0004.1004", "2004"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Po0004.1004') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

        expected_output_bind = "Interface Po0004.1004 IP disabled and address(es) removed due to binding VRF Vrf1.\n"
        cmds = config.config.commands["interface"].commands["vrf"].commands["bind"]
        result = runner.invoke(cmds, ["Po0004.1004", "Vrf1"], obj=vrf_obj)
        assert result.exit_code == 0
        assert ('Vrf1') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Po0004.1004']['vrf_name']
        assert result.output == expected_output_bind

        expected_output_unbind = "Interface Po0004.1004 IP disabled and address(es) removed due to unbinding VRF.\n"
        result = runner.invoke(config.config.commands["interface"].commands["vrf"].commands["unbind"], ["Po0004.1004"], obj=vrf_obj)
        assert result.exit_code == 0
        assert ('vrf_name') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Po0004.1004']
        assert result.output == expected_output_unbind

        result = runner.invoke(config.config.commands["subinterface"].commands["del"], ["Po0004.1004"], obj=obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Po0004.1004') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_subintf_vnet_bind_unbind(self):
        runner = CliRunner()
        db = Db()
        obj = {'config_db': db.cfgdb, 'namespace': db.db.namespace}
        intf_obj = {'db': db.cfgdb, 'namespace': db.db.namespace}

        db.cfgdb.set_entry("VXLAN_TUNNEL", "tunnel1", {"src_ip": "10.1.0.1", "dst_port": "4789"})

        # Add Vnet_1000
        result = runner.invoke(config.config.commands["vnet"].commands["add"], ["Vnet_1000", "222", "tunnel1"], obj=db)
        assert ('Vnet_1000') in db.cfgdb.get_table('VNET')
        assert result.exit_code == 0

        result = runner.invoke(config.config.commands["subinterface"].commands["add"], ["Eth0.102", "102"], obj=intf_obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Eth0.102') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.102']['admin_status'] == 'up'

        output = "Interface Eth0.102 IP disabled and address(es) removed due to binding VRF Vnet_1000.\n"
        cmds = config.config.commands["interface"].commands["vrf"].commands["bind"]
        result = runner.invoke(cmds, ["Eth0.102", "Vnet_1000"], obj=obj)
        assert result.exit_code == 0
        assert ('Vnet_1000') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.102']['vnet_name']
        assert result.output == output

        expected_output = "Interface Eth0.102 IP disabled and address(es) removed due to unbinding VRF.\n"
        cmds = config.config.commands["interface"].commands["vrf"].commands["unbind"]
        result = runner.invoke(cmds, ["Eth0.102"], obj=obj)
        assert result.exit_code == 0
        assert ('vnet_name') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.102']
        assert result.output == expected_output

        result = runner.invoke(config.config.commands["subinterface"].commands["del"], ["Eth0.102"], obj=intf_obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Eth0.102') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

        # shut name subintf vrf bind unbind check
        cmds = config.config.commands["subinterface"].commands["add"]
        result = runner.invoke(cmds, ["Eth0.1002", "2002"], obj=intf_obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Eth0.1002') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

        expected_output = "Interface Eth0.1002 IP disabled and address(es) removed due to binding VRF Vnet_1000.\n"
        cmds = config.config.commands["interface"].commands["vrf"].commands["bind"]
        result = runner.invoke(cmds, ["Eth0.1002", "Vnet_1000"], obj=obj)
        assert result.exit_code == 0
        assert ('Vnet_1000') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.1002']['vnet_name']
        assert result.output == expected_output

        output = "Interface Eth0.1002 IP disabled and address(es) removed due to unbinding VRF.\n"
        cmds = config.config.commands["interface"].commands["vrf"].commands["unbind"]
        result = runner.invoke(cmds, ["Eth0.1002"], obj=obj)
        assert result.exit_code == 0
        assert ('vnet_name') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Eth0.1002']
        assert result.output == output

        result = runner.invoke(config.config.commands["subinterface"].commands["del"], ["Eth0.1002"], obj=intf_obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Eth0.1002') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

        # Po subintf vrf bind unbind check
        cmds = config.config.commands["subinterface"].commands["add"]
        result = runner.invoke(cmds, ["Po0004.1004", "2004"], obj=intf_obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Po0004.1004') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

        output = "Interface Po0004.1004 IP disabled and address(es) removed due to binding VRF Vnet_1000.\n"
        cmds = config.config.commands["interface"].commands["vrf"].commands["bind"]
        result = runner.invoke(cmds, ["Po0004.1004", "Vnet_1000"], obj=obj)
        assert result.exit_code == 0
        assert ('Vnet_1000') in db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Po0004.1004']['vnet_name']
        assert result.output == output

        output = "Interface Po0004.1004 IP disabled and address(es) removed due to unbinding VRF.\n"
        cmds = config.config.commands["interface"].commands["vrf"].commands["unbind"]
        result = runner.invoke(cmds, ["Po0004.1004"], obj=obj)
        assert result.exit_code == 0
        assert ('vnet_name') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')['Po0004.1004']
        assert result.output == output

        result = runner.invoke(config.config.commands["subinterface"].commands["del"], ["Po0004.1004"], obj=intf_obj)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert ('Po0004.1004') not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_subintf_via_group_command(self):
        runner = CliRunner()
        result = runner.invoke(config.config.commands["subinterface"],
                               ["add", "Ethernet0.102"])
        print(result.exit_code, result.output)
        assert result.exit_code == 0

    def test_subintf_via_group_command_with_redis_socket(self):
        runner = CliRunner()
        result = runner.invoke(config.config.commands["subinterface"],
                               ["-s", "/tmp/test.sock", "add", "Ethernet0.103"])
        print(result.exit_code, result.output)
        assert result.exit_code == 0

    def test_add_subintf_invalid_encoded_vlan_id(self):
        runner = CliRunner()
        db = Db()
        obj = {'db': db.cfgdb}
        err_msg = "VLAN ID must be in range 1-4094"
        invalid_names = [
            ("Ethernet0.0", None),
            ("Ethernet0.4095", None),
            ("Ethernet0.", None),
            ("Ethernet0.10.5", None),
            ("Ethernet0.abc", None),
            ("Eth0.0", "5"),
            ("Po0004.0", "5"),
        ]
        for name, vid in invalid_names:
            args = [name] if vid is None else [name, vid]
            result = runner.invoke(config.config.commands["subinterface"].commands["add"], args, obj=obj)
            assert result.exit_code != 0
            assert err_msg in result.output
            assert name not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_add_subintf_vlan_id_boundaries(self):
        runner = CliRunner()
        db = Db()
        obj = {'db': db.cfgdb}
        for name, vid in [("Eth0.1", "1"), ("Eth0.4094", "4094")]:
            result = runner.invoke(config.config.commands["subinterface"].commands["add"], [name, vid], obj=obj)
            assert result.exit_code == 0
            assert name in db.cfgdb.get_table('VLAN_SUB_INTERFACE')
            assert db.cfgdb.get_table('VLAN_SUB_INTERFACE')[name]['vlan'] == vid
            assert db.cfgdb.get_table('VLAN_SUB_INTERFACE')[name]['admin_status'] == 'up'

    @classmethod
    def teardown_class(cls):
        print("TEARDOWN")


class TestSubinterfaceShortName(object):
    """New Ethernet/PortChannel subinterfaces are stored under their short name."""

    @classmethod
    def setup_class(cls):
        os.environ['UTILITIES_UNIT_TESTING'] = "1"
        print("SETUP")

    @classmethod
    def teardown_class(cls):
        print("TEARDOWN")

    @staticmethod
    def add(runner, db, name, vid=None):
        args = [name] if vid is None else [name, vid]
        return runner.invoke(config.config.commands["subinterface"].commands["add"], args, obj={'db': db.cfgdb})

    @staticmethod
    def delete(runner, db, name):
        return runner.invoke(config.config.commands["subinterface"].commands["del"], [name], obj={'db': db.cfgdb})

    def test_add_long_name_creates_short_name(self):
        runner = CliRunner()
        db = Db()

        result = self.add(runner, db, "PortChannel0002.100")
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert "PortChannel0002.100 -> Po0002.100" in result.output
        subintf_db = db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert 'Po0002.100' in subintf_db
        assert subintf_db['Po0002.100']['vlan'] == '100'
        assert subintf_db['Po0002.100']['admin_status'] == 'up'
        assert 'PortChannel0002.100' not in subintf_db

        result = self.add(runner, db, "Ethernet44.1")
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert "Ethernet44.1 -> Eth44.1" in result.output
        subintf_db = db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert subintf_db['Eth44.1']['vlan'] == '1'
        assert 'Ethernet44.1' not in subintf_db

    def test_add_breakout_port_long_name(self):
        runner = CliRunner()
        db = Db()
        db.cfgdb.set_entry('PORT', 'Ethernet28_1',
                           {"alias": "etp28_1", "index": "100", "lanes": "0",
                            "mtu": "9100", "admin_status": "up", "mode": "routed"})

        result = self.add(runner, db, "Ethernet28_1.10", "10")
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert "Ethernet28_1.10 -> Eth28_1.10" in result.output

        result = self.add(runner, db, "Ethernet28_1.1000", "1000")
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert "Ethernet28_1.1000 -> Eth28_1.1000" in result.output

        subintf_db = db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert subintf_db['Eth28_1.10']['vlan'] == '10'
        assert subintf_db['Eth28_1.1000']['vlan'] == '1000'
        assert 'Ethernet28_1.10' not in subintf_db
        assert 'Ethernet28_1.1000' not in subintf_db

    def test_add_long_name_with_mismatching_vid(self):
        runner = CliRunner()
        db = Db()

        result = self.add(runner, db, "PortChannel0002.100", "200")
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert "does not match" in result.output
        assert 'Po0002.100' not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_add_reuses_existing_long_row(self):
        runner = CliRunner()
        db = Db()
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', 'Ethernet44.100', {"admin_status": "up"})

        result = self.add(runner, db, "Ethernet44.100")
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert "already exists" in result.output
        assert 'Eth44.100' not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

        result = self.add(runner, db, "Eth44.100", "100")
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert "already exists" in result.output
        assert 'Eth44.100' not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_add_short_row_vlan_mismatch_conflict(self):
        runner = CliRunner()
        db = Db()
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', 'Eth44.100', {"vlan": "200", "admin_status": "up"})

        result = self.add(runner, db, "Ethernet44.100")
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert "does not match" in result.output

    def test_add_conflict_when_both_forms_exist(self):
        runner = CliRunner()
        db = Db()
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', 'Ethernet44.100', {"vlan": "100", "admin_status": "up"})
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', 'Eth44.100', {"vlan": "100", "admin_status": "up"})

        result = self.add(runner, db, "Ethernet44.100")
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert "exist" in result.output

    def test_add_invalid_legacy_long_row(self):
        runner = CliRunner()
        db = Db()
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', 'PortChannel0002.100', {"vlan": "100"})

        result = self.add(runner, db, "PortChannel0002.100")
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert "invalid legacy" in result.output
        assert 'Po0002.100' not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_add_duplicate_vlan_across_forms(self):
        runner = CliRunner()
        db = Db()
        # Ethernet0.10 has no vlan field, so its VLAN is the name suffix (10).
        result = self.add(runner, db, "Eth0.100", "10")
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert "already configured" in result.output
        assert 'Eth0.100' not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_add_invalid_parent_prefix(self):
        runner = CliRunner()
        db = Db()
        for name in ["PoChannel01.2001", "Ethe28_1.1000"]:
            result = self.add(runner, db, name, "2001")
            print(result.exit_code, result.output)
            assert result.exit_code != 0
            assert name not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_del_resolves_existing_short_row(self):
        runner = CliRunner()
        db = Db()

        result = self.add(runner, db, "PortChannel0002.100")
        assert result.exit_code == 0
        assert 'Po0002.100' in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

        result = self.delete(runner, db, "PortChannel0002.100")
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert 'Po0002.100' not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_del_both_forms(self):
        runner = CliRunner()
        db = Db()
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', 'Ethernet44.100', {"vlan": "100", "admin_status": "up"})
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', 'Eth44.100', {"vlan": "100", "admin_status": "up"})

        result = self.delete(runner, db, "Ethernet44.100")
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert "Warning" in result.output
        assert 'Ethernet44.100' not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert 'Eth44.100' not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')


class TestSubinterfaceIpShortName(object):
    """config interface ip add/remove auto-creates short-name subinterfaces."""

    @classmethod
    def setup_class(cls):
        os.environ['UTILITIES_UNIT_TESTING'] = "1"
        print("SETUP")

    @classmethod
    def teardown_class(cls):
        print("TEARDOWN")

    @staticmethod
    def ip_add(runner, db, name, ip_addr, extra=None):
        args = [name, ip_addr] + (extra or [])
        return runner.invoke(config.config.commands["interface"].commands["ip"].commands["add"],
                             args, obj={'config_db': db.cfgdb})

    @staticmethod
    def ip_remove(runner, db, name, ip_addr):
        return runner.invoke(config.config.commands["interface"].commands["ip"].commands["remove"],
                             [name, ip_addr], obj={'config_db': db.cfgdb})

    def test_ip_add_long_name_creates_short_name(self):
        runner = CliRunner()
        db = Db()

        result = self.ip_add(runner, db, "PortChannel0002.100", "8.100.0.1/24")
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert "Converting subinterface PortChannel0002.100 to short name format Po0002.100" in result.output

        subintf_db = db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert 'Po0002.100' in subintf_db
        assert subintf_db['Po0002.100']['vlan'] == '100'
        assert ('Po0002.100', '8.100.0.1/24') in subintf_db
        assert 'PortChannel0002.100' not in subintf_db

    def test_ip_add_short_name_autofills_vlan(self):
        runner = CliRunner()
        db = Db()

        result = self.ip_add(runner, db, "Po0002.2002", "10.200.2.2/24")
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        subintf_db = db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert subintf_db['Po0002.2002']['vlan'] == '2002'
        assert ('Po0002.2002', '10.200.2.2/24') in subintf_db

    def test_ip_add_breakout_port_long_name(self):
        runner = CliRunner()
        db = Db()
        db.cfgdb.set_entry('PORT', 'Ethernet28_1',
                           {"alias": "etp28_1", "index": "100", "lanes": "0",
                            "mtu": "9100", "admin_status": "up", "mode": "routed"})

        result = self.ip_add(runner, db, "Ethernet28_1.1000", "9.28.1.2/24")
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert "Converting subinterface Ethernet28_1.1000 to short name format Eth28_1.1000" in result.output
        subintf_db = db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert subintf_db['Eth28_1.1000']['vlan'] == '1000'
        assert ('Eth28_1.1000', '9.28.1.2/24') in subintf_db

    def test_ip_add_reuses_existing_long_row(self):
        runner = CliRunner()
        db = Db()
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', 'Ethernet44.100', {"admin_status": "up"})

        result = self.ip_add(runner, db, "Ethernet44.100", "8.100.0.1/24")
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        subintf_db = db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert ('Ethernet44.100', '8.100.0.1/24') in subintf_db
        assert 'Eth44.100' not in subintf_db

    def test_ip_add_long_input_reuses_short_row(self):
        runner = CliRunner()
        db = Db()
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', 'Eth44.100', {"vlan": "100", "admin_status": "up"})

        result = self.ip_add(runner, db, "Ethernet44.100", "8.100.1.1/24")
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert result.output == ""  # quiet: reuse of existing short row prints nothing
        subintf_db = db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert ('Eth44.100', '8.100.1.1/24') in subintf_db
        assert 'Ethernet44.100' not in subintf_db

    def test_ip_add_short_vlan_mismatch_conflict(self):
        runner = CliRunner()
        db = Db()
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', 'Eth44.100', {"vlan": "200", "admin_status": "up"})

        result = self.ip_add(runner, db, "Ethernet44.100", "8.100.1.1/24")
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert "does not match" in result.output

    def test_ip_add_invalid_legacy_row(self):
        runner = CliRunner()
        db = Db()
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', 'PortChannel0002.100', {"vlan": "100"})

        result = self.ip_add(runner, db, "PortChannel0002.100", "8.100.0.1/24")
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert "invalid legacy" in result.output
        assert 'Po0002.100' not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_ip_add_conflict_when_both_forms_exist(self):
        runner = CliRunner()
        db = Db()
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', 'Ethernet44.100', {"vlan": "100", "admin_status": "up"})
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', 'Eth44.100', {"vlan": "100", "admin_status": "up"})

        result = self.ip_add(runner, db, "Ethernet44.100", "8.100.1.1/24")
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert "exist" in result.output

    def test_ip_add_secondary_on_subinterface_rejected(self):
        runner = CliRunner()
        db = Db()

        result = self.ip_add(runner, db, "Po0002.100", "8.1.1.1/24", ["--secondary"])
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert "--secondary" in result.output
        assert 'Po0002.100' not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_ip_remove_long_input_operates_short_row(self):
        runner = CliRunner()
        db = Db()
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', 'Po0002.100', {"vlan": "100", "admin_status": "up"})
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', ('Po0002.100', '8.100.0.1/24'), {"NULL": "NULL"})
        db.cfgdb.set_entry('VLAN_SUB_INTERFACE', ('Po0002.100', '8.100.0.2/24'), {"NULL": "NULL"})

        result = self.ip_remove(runner, db, "PortChannel0002.100", "8.100.0.1/24")
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert result.output == ""  # quiet: operating on existing short row prints nothing
        subintf_db = db.cfgdb.get_table('VLAN_SUB_INTERFACE')
        assert ('Po0002.100', '8.100.0.1/24') not in subintf_db
        assert ('Po0002.100', '8.100.0.2/24') in subintf_db
        assert 'Po0002.100' in subintf_db

    def test_ip_remove_non_existent_subinterface(self):
        runner = CliRunner()
        db = Db()

        result = self.ip_remove(runner, db, "Po0002.999", "8.99.0.1/24")
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert "does not exist" in result.output
        assert 'Po0002.999' not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

    def test_ip_add_invalid_vlan_suffix(self):
        runner = CliRunner()
        db = Db()
        for name in ["Ethernet44.0", "Ethernet44.4095", "Ethernet44.abc"]:
            result = self.ip_add(runner, db, name, "8.1.1.1/24")
            print(result.exit_code, result.output)
            assert result.exit_code != 0
            assert "VLAN ID must be in range 1-4094" in result.output

    def test_ip_add_invalid_parent_prefix(self):
        runner = CliRunner()
        db = Db()
        for name in ["PoChannel01.2001", "Ethe28_1.1000"]:
            result = self.ip_add(runner, db, name, "8.1.1.1/24")
            print(result.exit_code, result.output)
            assert result.exit_code != 0
            assert name not in db.cfgdb.get_table('VLAN_SUB_INTERFACE')

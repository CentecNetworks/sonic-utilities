import os
from unittest import mock as ut_mock

from click.testing import CliRunner

import config.main as config
from utilities_common.db import Db

ARP_CMD = config.config.commands["arp"]
ADD_CMD = ARP_CMD.commands["add"]
DEL_CMD = ARP_CMD.commands["del"]
ARP_TIMEOUT_CMD = config.config.commands["arp-timeout"]


def _invoke(runner, cmd, args, db):
    # pass_db expects the Db instance itself via ctx.obj, so pass self.db
    # to keep the command handler on the same mock store the test asserts on.
    with ut_mock.patch(
            'config.validated_config_db_connector.device_info.is_yang_config_validation_enabled',
            return_value=False):
        return runner.invoke(cmd, args, obj=db)


class TestArpConfig(object):
    @classmethod
    def setup_class(cls):
        os.environ['UTILITIES_UNIT_TESTING'] = "1"

    def setup_method(self, method):
        self.db = Db()
        self.runner = CliRunner()

    def teardown_method(self, method):
        cfgdb = self.db.cfgdb
        cfgdb.set_entry('NEIGH', 'Vlan1000|192.168.0.50', None)
        cfgdb.set_entry('NEIGH', 'Vlan1000|fc00::50', None)
        cfgdb.set_entry('NEIGH', 'Vlan1001|192.168.0.50', None)
        cfgdb.set_entry('VLAN_INTERFACE', 'Vlan1000|192.168.0.1/24', None)
        cfgdb.set_entry('VLAN_INTERFACE', 'Vlan1000|10.0.0.1/24', None)
        cfgdb.set_entry('VLAN_INTERFACE', 'Vlan1000|fc00::1/64', None)
        cfgdb.set_entry('VLAN_INTERFACE', 'Vlan1000', None)
        cfgdb.set_entry('VLAN_INTERFACE', 'Vlan1001', None)
        cfgdb.mod_entry('DEVICE_METADATA', 'localhost', {'arp_timeout': ''})

    def test_add_with_matching_subnet(self):
        self.db.cfgdb.set_entry('VLAN_INTERFACE', 'Vlan1000|192.168.0.1/24',
                                {'family': 'IPv4', 'scope': 'global'})

        result = _invoke(self.runner, ADD_CMD,
                         ['Vlan1000', '192.168.0.50', 'AA:BB:CC:DD:EE:FF'], self.db)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert result.output == ''

        entry = self.db.cfgdb.get_entry('NEIGH', 'Vlan1000|192.168.0.50')
        assert entry.get('neigh') == 'AA:BB:CC:DD:EE:FF'
        assert entry.get('family') == 'IPv4'

    def test_add_rejects_subnet_mismatch(self):
        self.db.cfgdb.set_entry('VLAN_INTERFACE', 'Vlan1000|10.0.0.1/24',
                                {'family': 'IPv4', 'scope': 'global'})

        result = _invoke(self.runner, ADD_CMD,
                         ['Vlan1000', '10.0.1.50', 'AA:BB:CC:DD:EE:FF'], self.db)
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert 'No subnet-matching IP' in result.output
        assert not self.db.cfgdb.get_entry('NEIGH', 'Vlan1000|10.0.1.50')

    def test_add_warns_when_no_ip_configured(self):
        result = _invoke(self.runner, ADD_CMD,
                         ['Vlan1001', '192.168.0.50', 'AA:BB:CC:DD:EE:FF'], self.db)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert 'Warning' in result.output

        entry = self.db.cfgdb.get_entry('NEIGH', 'Vlan1001|192.168.0.50')
        assert entry.get('neigh') == 'AA:BB:CC:DD:EE:FF'

    def test_add_v6_with_matching_subnet(self):
        self.db.cfgdb.set_entry('VLAN_INTERFACE', 'Vlan1000|fc00::1/64',
                                {'family': 'IPv6', 'scope': 'global'})

        result = _invoke(self.runner, ADD_CMD,
                         ['Vlan1000', 'fc00::50', 'AA:BB:CC:DD:EE:FE'], self.db)
        print(result.exit_code, result.output)
        assert result.exit_code == 0

        entry = self.db.cfgdb.get_entry('NEIGH', 'Vlan1000|fc00::50')
        assert entry.get('neigh') == 'AA:BB:CC:DD:EE:FE'
        assert entry.get('family') == 'IPv6'

    def test_add_annotates_vrf(self):
        self.db.cfgdb.set_entry('VLAN_INTERFACE', 'Vlan1000', {'vrf_name': 'Vrf_1'})
        self.db.cfgdb.set_entry('VLAN_INTERFACE', 'Vlan1000|192.168.0.1/24',
                                {'family': 'IPv4', 'scope': 'global'})

        result = _invoke(self.runner, ADD_CMD,
                         ['Vlan1000', '192.168.0.50', 'AA:BB:CC:DD:EE:FF'], self.db)
        print(result.exit_code, result.output)
        assert result.exit_code == 0

        entry = self.db.cfgdb.get_entry('NEIGH', 'Vlan1000|192.168.0.50')
        assert entry.get('neigh') == 'AA:BB:CC:DD:EE:FF'

    def test_add_rejects_invalid_inputs(self):
        cases = [
            (['Vlan1000', '1.2.3.4.5', 'AA:BB:CC:DD:EE:FF'], 'Invalid IP address'),
            (['Vlan1000', '224.0.0.1', 'AA:BB:CC:DD:EE:FF'], 'not a global unicast address'),
            (['Vlan1000', '192.168.0.50', 'AABBCCDDEEFF'], 'Invalid MAC address'),
            (['Vlan1000', '192.168.0.50', '01:00:5e:00:00:01'], 'multicast/broadcast address'),
            (['Loopback0', '192.168.0.50', 'AA:BB:CC:DD:EE:FF'], 'not valid for static ARP'),
            (['badintf', '192.168.0.50', 'AA:BB:CC:DD:EE:FF'], 'not valid for static ARP'),
        ]
        for args, expected in cases:
            result = _invoke(self.runner, ADD_CMD, args, self.db)
            print(result.exit_code, result.output)
            assert result.exit_code != 0
            assert expected in result.output

    def test_del_static_neigh(self):
        self.db.cfgdb.set_entry('NEIGH', 'Vlan1000|192.168.0.50',
                                {'neigh': 'AA:BB:CC:DD:EE:FF', 'family': 'IPv4'})

        result = _invoke(self.runner, DEL_CMD, ['Vlan1000', '192.168.0.50'], self.db)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert not self.db.cfgdb.get_entry('NEIGH', 'Vlan1000|192.168.0.50')

        result = _invoke(self.runner, DEL_CMD, ['Vlan1000', '192.168.0.50'], self.db)
        print(result.exit_code, result.output)
        assert result.exit_code != 0
        assert 'is not configured' in result.output

    def test_set_global_arp_timeout(self):
        result = _invoke(self.runner, ARP_TIMEOUT_CMD, ['300'], self.db)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert self.db.cfgdb.get_entry('DEVICE_METADATA', 'localhost').get('arp_timeout') == '300'

    def test_set_arp_timeout_range_reject(self):
        for seconds in ('0', '3601'):
            result = _invoke(self.runner, ARP_TIMEOUT_CMD, [seconds], self.db)
            print(result.exit_code, result.output)
            assert result.exit_code != 0
            assert 'Invalid aging time' in result.output
            assert not self.db.cfgdb.get_entry('DEVICE_METADATA', 'localhost').get('arp_timeout')

    def test_set_arp_timeout_platform_default(self):
        result = _invoke(self.runner, ARP_TIMEOUT_CMD, ['1800'], self.db)
        print(result.exit_code, result.output)
        assert result.exit_code == 0
        assert self.db.cfgdb.get_entry('DEVICE_METADATA', 'localhost').get('arp_timeout') == '1800'

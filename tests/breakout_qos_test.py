import json
import os
import tempfile
from unittest import mock as ut_mock

from click.testing import CliRunner

import config.main as config
from utilities_common.db import Db

BREAKOUT_CMD = config.config.commands["interface"].commands["breakout"]

BREAKOUT_JSON = {
    "interfaces": {
        "Ethernet11": {
            "lanes": "65,66,67,68,69,70,71,72",
            "index": "11,12,13,14,15,16,17,18",
            "breakout_modes": {
                "1x400G[200G,100G,40G]": ["Ethernet11"],
                "4x100G[50G,25G,10G]": ["Ethernet11_1", "Ethernet11_2", "Ethernet11_3", "Ethernet11_4"]
            }
        }
    }
}


class MockDPB(object):
    """Stand-in for ConfigMgmtDPB; port add/remove is not simulated."""

    def __init__(self, debug=False):
        pass

    def breakOutPort(self, delPorts=list(), portJson=dict(), force=False, loadDefConfig=False):
        return ([], True)

    def tablesWithOutYang(self):
        return []


def _seed_split(db):
    cfg = db.cfgdb
    cfg.set_entry('PORT', 'Ethernet11', {'lanes': '65,66,67,68', 'speed': '400000'})
    cfg.set_entry('BREAKOUT_CFG', 'Ethernet11', {'brkout_mode': '1x400G[200G,100G,40G]'})
    cfg.set_entry('BUFFER_QUEUE', 'Ethernet11|0-3', {'profile': 'ctc_lossless_queue'})
    cfg.set_entry('BUFFER_QUEUE', 'Ethernet11|4-7', {'profile': 'ctc_lossy_queue'})
    cfg.set_entry('BUFFER_PG', 'Ethernet11|0-7', {'profile': 'ctc_lossless_pg'})
    cfg.set_entry('PORT_QOS_MAP', 'Ethernet11',
                  {'dscp_to_tc_map': 'ctc_dscp2tc_map', 'pfc_enable': '3,4',
                   'pfcwd_sw_enable': '3,4', 'scheduler': 'ifce_sch_Ethernet11'})
    cfg.set_entry('SCHEDULER', 'ifce_sch_Ethernet11',
                  {'meter_type': 'bytes', 'pir': '200000000'})
    cfg.set_entry('PFC_WD', 'Ethernet11', {'action': 'drop', 'detection_time': '200'})
    cfg.set_entry('QUEUE', 'Ethernet11|0-3', {'scheduler': 'ctc_sched_dwrr'})


def _seed_merge(db):
    cfg = db.cfgdb
    cfg.set_entry('PORT', 'Ethernet11', {'lanes': '65,66,67,68', 'speed': '400000'})
    cfg.set_entry('BREAKOUT_CFG', 'Ethernet11', {'brkout_mode': '4x100G[50G,25G,10G]'})
    for i in range(1, 5):
        port = 'Ethernet11_{}'.format(i)
        cfg.set_entry('PORT', port, {'lanes': '65', 'speed': '100000'})
        cfg.set_entry('BREAKOUT_CFG', port, {'brkout_mode': '4x100G[50G,25G,10G]'})
    # first child carries the full QoS configuration
    cfg.set_entry('BUFFER_QUEUE', 'Ethernet11_1|0-3', {'profile': 'ctc_lossless_queue'})
    cfg.set_entry('BUFFER_PG', 'Ethernet11_1|0-7', {'profile': 'ctc_lossless_pg'})
    cfg.set_entry('PORT_QOS_MAP', 'Ethernet11_1',
                  {'pfc_enable': '3,4', 'pfcwd_sw_enable': '3,4',
                   'scheduler': 'ifce_sch_Ethernet11_1'})
    cfg.set_entry('SCHEDULER', 'ifce_sch_Ethernet11_1',
                  {'meter_type': 'bytes', 'pir': '200000000'})
    cfg.set_entry('PFC_WD', 'Ethernet11_1', {'action': 'drop'})
    cfg.set_entry('QUEUE', 'Ethernet11_1|0-3', {'scheduler': 'ctc_sched_dwrr'})
    # second child carries a different configuration that must NOT be inherited
    cfg.set_entry('BUFFER_QUEUE', 'Ethernet11_2|0-3', {'profile': 'other_queue'})
    cfg.set_entry('PORT_QOS_MAP', 'Ethernet11_2', {'pfc_enable': '4', 'pfcwd_sw_enable': '4'})
    cfg.set_entry('QUEUE', 'Ethernet11_2|0-3', {'scheduler': 'other_sched'})


class TestBreakoutQosMigration(object):
    def setup_method(self, method):
        self.db = Db()
        self.runner = CliRunner()
        fd, self.breakout_file = tempfile.mkstemp(suffix='.json')
        os.close(fd)
        with open(self.breakout_file, 'w') as f:
            json.dump(BREAKOUT_JSON, f)
        if os.path.exists(config.QOS_BREAKOUT_SNAPSHOT_FILE):
            os.remove(config.QOS_BREAKOUT_SNAPSHOT_FILE)

    def teardown_method(self, method):
        if os.path.exists(self.breakout_file):
            os.remove(self.breakout_file)
        if os.path.exists(config.QOS_BREAKOUT_SNAPSHOT_FILE):
            os.remove(config.QOS_BREAKOUT_SNAPSHOT_FILE)

    def _invoke(self, args, wait_mock=None):
        # config.main binds sonic_py_common.device_info, so patching the
        # attribute on the imported module works for both probe paths.
        # breakout reads ctx.obj['config_db'], so the test provides the
        # mock connector directly as the context object
        with ut_mock.patch.object(config.device_info, 'get_path_to_port_config_file',
                                  return_value=self.breakout_file):
            with ut_mock.patch('config.main.ConfigMgmtDPB', MockDPB):
                with ut_mock.patch(
                        'config.validated_config_db_connector.device_info.is_yang_config_validation_enabled',
                        return_value=False):
                    with ut_mock.patch('config.main._breakout_qos_wait_ports_ready',
                                       return_value=[]) as wait:
                        result = self.runner.invoke(BREAKOUT_CMD, args,
                                                    obj={'config_db': self.db.cfgdb})
                        if wait_mock is not None:
                            wait_mock.append(wait)
                        return result

    def test_split_migrates_qos_to_children(self):
        _seed_split(self.db)
        wait_mock = []
        result = self._invoke(['Ethernet11', '4x100G[50G,25G,10G]', '-f', '-y'],
                              wait_mock=wait_mock)
        assert result.exit_code == 0, result.output
        # migration writes only after portsorch materialized the new ports
        wait_mock[0].assert_called_once_with({'Ethernet11_1', 'Ethernet11_2', 'Ethernet11_3', 'Ethernet11_4'})
        cfg = self.db.cfgdb
        for i in range(1, 5):
            port = 'Ethernet11_{}'.format(i)
            assert cfg.get_entry('BUFFER_QUEUE', '{}|0-3'.format(port)) == {'profile': 'ctc_lossless_queue'}
            assert cfg.get_entry('BUFFER_QUEUE', '{}|4-7'.format(port)) == {'profile': 'ctc_lossy_queue'}
            assert cfg.get_entry('BUFFER_PG', '{}|0-7'.format(port)) == {'profile': 'ctc_lossless_pg'}
            pqm = cfg.get_entry('PORT_QOS_MAP', port)
            assert pqm['pfc_enable'] == '3,4'
            assert pqm['pfcwd_sw_enable'] == '3,4'
            assert pqm['dscp_to_tc_map'] == 'ctc_dscp2tc_map'
            assert pqm['scheduler'] == 'ifce_sch_{}'.format(port)
            assert cfg.get_entry('SCHEDULER', 'ifce_sch_{}'.format(port)) == {'meter_type': 'bytes', 'pir': '200000000'}
            assert cfg.get_entry('QUEUE', '{}|0-3'.format(port)) == {'scheduler': 'ctc_sched_dwrr'}
            assert cfg.get_entry('PFC_WD', port) == {'action': 'drop', 'detection_time': '200'}
        assert not cfg.get_entry('PORT_QOS_MAP', 'Ethernet11')
        assert not cfg.get_entry('BUFFER_QUEUE', 'Ethernet11|0-3')
        assert not cfg.get_entry('BUFFER_QUEUE', 'Ethernet11|4-7')
        assert not cfg.get_entry('BUFFER_PG', 'Ethernet11|0-7')
        assert not cfg.get_entry('SCHEDULER', 'ifce_sch_Ethernet11')
        assert not cfg.get_entry('PFC_WD', 'Ethernet11')
        assert not cfg.get_entry('QUEUE', 'Ethernet11|0-3')

    def test_split_migrates_with_device_style_get_table(self):
        """get_table on a live device returns entry keys without the table
        name (single-segment keys as strings, multi-segment keys as tuples);
        the migration must normalize them back to the full form."""
        _seed_split(self.db)
        cfg = self.db.cfgdb
        real_get_table = cfg.get_table

        def device_style_get_table(table, *args, **kwargs):
            out = {}
            for k, v in (real_get_table(table, *args, **kwargs) or {}).items():
                if isinstance(k, str) and k.startswith(table + '|'):
                    rest = k[len(table) + 1:]
                    k = tuple(rest.split('|')) if '|' in rest else rest
                out[k] = v
            return out

        with ut_mock.patch.object(cfg, 'get_table', side_effect=device_style_get_table):
            result = self._invoke(['Ethernet11', '4x100G[50G,25G,10G]', '-f', '-y'])
        assert result.exit_code == 0, result.output
        cfg = self.db.cfgdb
        for i in range(1, 5):
            port = 'Ethernet11_{}'.format(i)
            assert cfg.get_entry('BUFFER_QUEUE', '{}|0-3'.format(port)) == {'profile': 'ctc_lossless_queue'}
            assert cfg.get_entry('BUFFER_PG', '{}|0-7'.format(port)) == {'profile': 'ctc_lossless_pg'}
            assert cfg.get_entry('PFC_WD', port) == {'action': 'drop', 'detection_time': '200'}
            assert cfg.get_entry('PORT_QOS_MAP', port)['scheduler'] == 'ifce_sch_{}'.format(port)
        assert not cfg.get_entry('BUFFER_QUEUE', 'Ethernet11|0-3')
        assert not cfg.get_entry('SCHEDULER', 'ifce_sch_Ethernet11')

    def test_merge_inherits_first_child(self):
        _seed_merge(self.db)
        result = self._invoke(['Ethernet11', '1x400G[200G,100G,40G]', '-f', '-y'])
        assert result.exit_code == 0, result.output
        cfg = self.db.cfgdb
        pqm = cfg.get_entry('PORT_QOS_MAP', 'Ethernet11')
        assert pqm['pfc_enable'] == '3,4'
        assert pqm['pfcwd_sw_enable'] == '3,4'
        assert pqm['scheduler'] == 'ifce_sch_Ethernet11'
        assert cfg.get_entry('SCHEDULER', 'ifce_sch_Ethernet11') == {'meter_type': 'bytes', 'pir': '200000000'}
        assert cfg.get_entry('BUFFER_QUEUE', 'Ethernet11|0-3') == {'profile': 'ctc_lossless_queue'}
        assert cfg.get_entry('BUFFER_PG', 'Ethernet11|0-7') == {'profile': 'ctc_lossless_pg'}
        assert cfg.get_entry('PFC_WD', 'Ethernet11') == {'action': 'drop'}
        assert cfg.get_entry('QUEUE', 'Ethernet11|0-3') == {'scheduler': 'ctc_sched_dwrr'}
        for i in range(1, 5):
            port = 'Ethernet11_{}'.format(i)
            assert not cfg.get_entry('PORT_QOS_MAP', port)
            assert not cfg.get_entry('BUFFER_QUEUE', '{}|0-3'.format(port))
            assert not cfg.get_entry('SCHEDULER', 'ifce_sch_{}'.format(port))
            assert not cfg.get_entry('PFC_WD', port)

    def test_merge_first_child_empty(self):
        _seed_merge(self.db)
        cfg = self.db.cfgdb
        cfg.set_entry('BUFFER_QUEUE', 'Ethernet11_1|0-3', None)
        cfg.set_entry('BUFFER_PG', 'Ethernet11_1|0-7', None)
        cfg.set_entry('PORT_QOS_MAP', 'Ethernet11_1', None)
        cfg.set_entry('SCHEDULER', 'ifce_sch_Ethernet11_1', None)
        cfg.set_entry('PFC_WD', 'Ethernet11_1', None)
        cfg.set_entry('QUEUE', 'Ethernet11_1|0-3', None)
        result = self._invoke(['Ethernet11', '1x400G[200G,100G,40G]', '-f', '-y'])
        assert result.exit_code == 0, result.output
        cfg = self.db.cfgdb
        assert not cfg.get_entry('PORT_QOS_MAP', 'Ethernet11')
        assert not cfg.get_entry('BUFFER_QUEUE', 'Ethernet11|0-3')
        assert not cfg.get_entry('SCHEDULER', 'ifce_sch_Ethernet11')
        assert not cfg.get_entry('QUEUE', 'Ethernet11|0-3')
        assert not cfg.get_entry('PORT_QOS_MAP', 'Ethernet11_2')

    def test_no_qos_migrate_keeps_original_behavior(self):
        _seed_split(self.db)
        result = self._invoke(['Ethernet11', '4x100G[50G,25G,10G]', '-f', '-y',
                               '--no-qos-migrate'])
        assert result.exit_code == 0, result.output
        cfg = self.db.cfgdb
        assert cfg.get_entry('BUFFER_QUEUE', 'Ethernet11|0-3') == {'profile': 'ctc_lossless_queue'}
        assert cfg.get_entry('PORT_QOS_MAP', 'Ethernet11')['pfc_enable'] == '3,4'
        assert cfg.get_entry('SCHEDULER', 'ifce_sch_Ethernet11') == {'meter_type': 'bytes', 'pir': '200000000'}
        assert cfg.get_entry('QUEUE', 'Ethernet11|0-3') == {'scheduler': 'ctc_sched_dwrr'}
        assert cfg.get_entry('PFC_WD', 'Ethernet11') == {'action': 'drop', 'detection_time': '200'}
        for i in range(1, 5):
            port = 'Ethernet11_{}'.format(i)
            assert not cfg.get_entry('BUFFER_QUEUE', '{}|0-3'.format(port))
            assert not cfg.get_entry('PORT_QOS_MAP', port)
            assert not cfg.get_entry('SCHEDULER', 'ifce_sch_{}'.format(port))
            assert not cfg.get_entry('QUEUE', '{}|0-3'.format(port))
            assert not cfg.get_entry('PFC_WD', port)

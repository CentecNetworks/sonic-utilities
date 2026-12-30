#!/usr/bin/env python3

"""Unit tests for the config monitor-link-group CLI.

config/monitor_link.py only imports click and utilities_common.cli, but the
latter transitively pulls in swsscommon/sonic_py_common, which exist only in
the SONiC dev container. As in tests/intfutil_monitor_link_test.py, the
module is exec'd into a fresh namespace with utilities_common.cli pre-seeded
to a stub, so the click command tree builds and these tests run anywhere
plain click runs.
"""

import os
import sys
import types

import click
from click.testing import CliRunner

CONFIG_MONITOR_LINK_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "config", "monitor_link.py"
)


class FakeConfigDb:
    """Dict-backed stand-in for the ConfigDBConnector surface the CLI uses."""

    def __init__(self, tables=None):
        self.tables = tables if tables is not None else {}

    def get_entry(self, table, key):
        return dict(self.tables.get(table, {}).get(key, {}))

    def set_entry(self, table, key, entry):
        if entry is None:
            self.tables.get(table, {}).pop(key, None)
        else:
            # Mirror the real ConfigDBConnector.set_entry: an HMSET merge that
            # also deletes every field absent from the new data. A plain
            # replace would hide exactly the stale-field bug this suite
            # guards against (removed leaf-list members staying in CONFIG_DB).
            current = self.tables.setdefault(table, {}).setdefault(key, {})
            for field in [f for f in current if f not in entry]:
                del current[field]
            current.update(entry)

    def get_table(self, table):
        return self.tables.get(table, {})


class FakeDb:
    def __init__(self, tables=None):
        self.cfgdb = FakeConfigDb(tables)


def _load_monitor_link_module():
    """Exec config/monitor_link.py with utilities_common.cli stubbed out."""
    stub_cli = types.ModuleType("utilities_common.cli")
    # pass_obj hands the tests' FakeDb to the command the same way the real
    # pass_db decorator hands over the Db instance they always supply.
    stub_cli.pass_db = click.pass_obj
    stub_pkg = types.ModuleType("utilities_common")
    names = (stub_pkg.__name__, stub_cli.__name__)
    saved = {name: sys.modules.get(name) for name in names}
    for name in names:
        sys.modules[name] = stub_pkg if name == "utilities_common" else stub_cli
    try:
        src = open(CONFIG_MONITOR_LINK_PATH).read()
        namespace = {}
        exec(compile(src, CONFIG_MONITOR_LINK_PATH, "exec"), namespace)
    finally:
        for name, module in saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module
    return namespace


MONITOR_LINK = _load_monitor_link_module()


def _full_output(result):
    """stdout + stderr across click versions: some mix stderr into
    result.output, others capture it separately."""
    out = result.output
    try:
        err = result.stderr or ""
    except (AttributeError, ValueError):
        err = ""
    if err and err not in out:
        out += err
    return out


class TestConfigMonitorLink:
    @classmethod
    def setup_class(cls):
        os.environ["UTILITIES_UNIT_TESTING"] = "1"

    @classmethod
    def teardown_class(cls):
        print("TEARDOWN")
        os.environ["UTILITIES_UNIT_TESTING"] = "0"

    def make_db(self):
        # A configured interface is one whose PORT entry exists and is truthy,
        # so the mock entries carry a field like the real ones do.
        return FakeDb({"PORT": {"Ethernet0": {"alias": "etp0"},
                                "Ethernet4": {"alias": "etp4"},
                                "Ethernet8": {"alias": "etp8"}}})

    def invoke(self, db, argv):
        return CliRunner().invoke(MONITOR_LINK["monitor_link_group"], argv, obj=db)

    def test_min_monitored_links_bounds(self):
        """IntRange bounds reject out-of-range min-monitored-links/link-up-delay."""
        db = self.make_db()
        max_min = MONITOR_LINK["MAX_MIN_MONITORED_LINKS"]
        max_delay = MONITOR_LINK["MAX_LINK_UP_DELAY_SEC"]

        for value in ("-1", str(max_min + 1)):
            result = self.invoke(db, ["add", "mlg1", "--min-monitored-links", value])
            assert result.exit_code == 2
        for value in ("-1", str(max_delay + 1)):
            result = self.invoke(db, ["add", "mlg1", "--link-up-delay", value])
            assert result.exit_code == 2
        assert db.cfgdb.get_table("MONITOR_LINK_GROUP") == {}

        self.invoke(db, ["add", "mlg1", "--monitored-links", "Ethernet0"])
        result = self.invoke(db, ["min-monitored-links", "mlg1", str(max_min + 1)])
        assert result.exit_code == 2
        result = self.invoke(db, ["link-up-delay", "mlg1", str(max_delay + 1)])
        assert result.exit_code == 2

    def test_min_monitored_links_capped_by_monitored_count(self):
        """min-monitored-links cannot exceed the monitored object count (links
        plus BGP neighbors), on both the add path and the min-monitored-links
        update path."""
        db = self.make_db()
        result = self.invoke(
            db, ["add", "mlg1", "--monitored-links", "Ethernet0", "--min-monitored-links", "2"])
        assert result.exit_code == 1
        assert "cannot exceed the number of monitored objects" in _full_output(result)

        self.invoke(db, ["add", "mlg1", "--monitored-links", "Ethernet0,Ethernet4"])
        result = self.invoke(db, ["min-monitored-links", "mlg1", "3"])
        assert result.exit_code == 1
        assert "cannot exceed the number of monitored objects" in _full_output(result)
        assert "min-monitored-links" not in db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")

    def test_add_with_monitored_bgp_neighbors(self):
        """--monitored-bgp-neighbors stores canonical CSV; duplicates fold and
        IPv6 spellings canonicalize to one form."""
        db = self.make_db()
        result = self.invoke(
            db, ["add", "mlg1", "--monitored-links", "Ethernet0",
                 "--monitored-bgp-neighbors", "10.0.0.1,10.0.0.1,0:0::1,::1"])
        assert result.exit_code == 0
        entry = db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")
        assert entry["monitored-bgp-neighbors"] == "10.0.0.1,::1"
        assert entry["monitored-links"] == "Ethernet0"

    def test_bgp_neighbor_remove_last(self):
        """Removing the last monitored BGP neighbor (min allows it) drops the
        field from CONFIG_DB entirely; the remove must not write the list
        back unchanged."""
        db = self.make_db()
        self.invoke(db, ["add", "mlg1", "--monitored-links", "Ethernet0",
                         "--min-monitored-links", "0",
                         "--monitored-bgp-neighbors", "100.29.0.2"])
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")["monitored-bgp-neighbors"] == "100.29.0.2"

        result = self.invoke(db, ["monitored-bgp-neighbors", "remove", "mlg1", "100.29.0.2"])
        assert result.exit_code == 0
        assert "monitored-bgp-neighbors" not in db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")["monitored-links"] == "Ethernet0"

    def test_bgp_neighbor_remove_one_of_many(self):
        """Removing one of several neighbors keeps the remaining ones."""
        db = self.make_db()
        self.invoke(db, ["add", "mlg1",
                         "--monitored-bgp-neighbors", "100.29.0.1,100.29.0.2"])
        result = self.invoke(db, ["monitored-bgp-neighbors", "remove", "mlg1", "100.29.0.1"])
        assert result.exit_code == 0
        # min defaults to 1 and one peer remains, so the removal is allowed
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")["monitored-bgp-neighbors"] == "100.29.0.2"

    def test_bgp_neighbor_remove_rejected_by_min(self):
        """Removing the only monitored object below min-monitored-links is
        rejected with the lower-it hint and leaves the field untouched."""
        db = self.make_db()
        self.invoke(db, ["add", "mlg1", "--monitored-bgp-neighbors", "100.29.0.2"])

        result = self.invoke(db, ["monitored-bgp-neighbors", "remove", "mlg1", "100.29.0.9"])
        assert result.exit_code == 1
        assert "is not configured as monitored-bgp-neighbors" in _full_output(result)

        result = self.invoke(db, ["monitored-bgp-neighbors", "remove", "mlg1", "100.29.0.2"])
        assert result.exit_code == 1
        assert "lower it before removing monitored-bgp-neighbors" in _full_output(result)
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")["monitored-bgp-neighbors"] == "100.29.0.2"

    def test_bgp_neighbor_remove_from_config_load_list_form(self):
        """A leaf-list array stored by `config load` (list instead of CSV
        string) removes correctly and is rewritten as CSV."""
        db = FakeDb({"MONITOR_LINK_GROUP": {"mlg1": {
            "min-monitored-links": "0",
            "monitored-bgp-neighbors": ["100.29.0.1", "100.29.0.2"]}}})
        result = self.invoke(db, ["monitored-bgp-neighbors", "remove", "mlg1", "100.29.0.2"])
        assert result.exit_code == 0
        entry = db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")
        assert entry["monitored-bgp-neighbors"] == "100.29.0.1"
        assert isinstance(entry["monitored-bgp-neighbors"], str)

    def test_add_with_invalid_bgp_neighbor_rejected(self):
        """An unparseable peer IP rejects the whole add."""
        db = self.make_db()
        result = self.invoke(
            db, ["add", "mlg1", "--monitored-links", "Ethernet0",
                 "--monitored-bgp-neighbors", "10.0.0.1,not-an-ip"])
        assert result.exit_code == 1
        assert "not a valid IPv4/IPv6 address" in _full_output(result)
        assert not db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")

    def test_add_min_monitored_links_counts_neighbors(self):
        """The add-path threshold check counts the neighbors passed on the
        same add, in the unified monitored-objects message."""
        db = self.make_db()
        result = self.invoke(
            db, ["add", "mlg1", "--monitored-links", "Ethernet0",
                 "--monitored-bgp-neighbors", "10.0.0.1",
                 "--min-monitored-links", "3"])
        assert result.exit_code == 1
        assert ("min-monitored-links (3) cannot exceed the number of monitored objects "
                "(1 links + 1 bgp neighbors)") in _full_output(result)
        assert not db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")

        # Boundary: threshold == links + neighbors is accepted
        result = self.invoke(
            db, ["add", "mlg2", "--monitored-links", "Ethernet0",
                 "--monitored-bgp-neighbors", "10.0.0.1",
                 "--min-monitored-links", "2"])
        assert result.exit_code == 0
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg2")["min-monitored-links"] == "2"

    def test_min_monitored_links_removal_guard(self):
        """Removing a monitored link below min-monitored-links is rejected until
        the threshold is lowered."""
        db = self.make_db()
        self.invoke(db, ["add", "mlg1", "--monitored-links", "Ethernet0,Ethernet4"])
        self.invoke(db, ["min-monitored-links", "mlg1", "2"])

        result = self.invoke(db, ["monitored-links", "remove", "mlg1", "Ethernet0"])
        assert result.exit_code == 1
        assert "lower it before removing monitored-links" in _full_output(result)
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")["monitored-links"] == \
            "Ethernet0,Ethernet4"

        self.invoke(db, ["min-monitored-links", "mlg1", "1"])
        result = self.invoke(db, ["monitored-links", "remove", "mlg1", "Ethernet0"])
        assert result.exit_code == 0
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")["monitored-links"] == "Ethernet4"

    def test_empty_group_keepalive_placeholder(self):
        """CONFIG_DB cannot hold an empty hash, so an entry with no fields left
        is kept alive with the default link-up-delay 0."""
        db = self.make_db()
        result = self.invoke(db, ["add", "mlg1"])
        assert result.exit_code == 0
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1") == {"link-up-delay": "0"}

        db = self.make_db()
        # Removing the only managed link leaves no fields behind either
        # (monitored links cannot get there: the removal guard keeps min >= 1
        # in force, which pins a non-empty entry).
        self.invoke(db, ["add", "mlg1", "--managed-links", "Ethernet4"])
        self.invoke(db, ["managed-links", "remove", "mlg1", "Ethernet4"])
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1") == {"link-up-delay": "0"}

    def test_links_subcommand_comma_separated(self):
        """monitored-links/managed-links add and remove take a single comma
        separated argument, matching the add command's option format, so the
        feature exposes one multi-value configuration scheme."""
        db = FakeDb({"PORT": {"Ethernet0": {"alias": "etp0"},
                              "Ethernet4": {"alias": "etp4"},
                              "Ethernet8": {"alias": "etp8"}},
                     "PORTCHANNEL": {"PortChannel8": {"members": "Ethernet8"}}})
        result = self.invoke(db, ["add", "mlg1"])
        assert result.exit_code == 0
        result = self.invoke(db, ["monitored-links", "add", "mlg1", "Ethernet0,Ethernet4"])
        assert result.exit_code == 0
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")["monitored-links"] == \
            "Ethernet0,Ethernet4"

        result = self.invoke(db, ["managed-links", "add", "mlg1", "Ethernet8,PortChannel8"])
        assert result.exit_code == 0
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")["managed-links"] == \
            "Ethernet8,PortChannel8"

        # min-monitored-links defaults to 1, so clearing all monitored-links
        # needs the threshold lowered to 0 first (removal guard).
        result = self.invoke(db, ["min-monitored-links", "mlg1", "0"])
        assert result.exit_code == 0
        result = self.invoke(db, ["monitored-links", "remove", "mlg1", "Ethernet0,Ethernet4"])
        assert result.exit_code == 0
        assert "monitored-links" not in db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")

        result = self.invoke(db, ["managed-links", "remove", "mlg1", "Ethernet8,PortChannel8"])
        assert result.exit_code == 0
        # link lists are dropped empty; the keepalive placeholder stays, and so
        # does the threshold set above.
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1") == {
            "link-up-delay": "0", "min-monitored-links": "0"}

    def test_group_name_validation(self):
        """Group names obey the YANG leaf constraints; '|' must be rejected
        because CONFIG_DB keys use it as the table separator."""
        db = self.make_db()
        result = self.invoke(db, ["add", "bad|name"])
        assert result.exit_code == 1
        assert "group name allows only alphanumerics, '_' and '-'" in _full_output(result)
        assert db.cfgdb.get_table("MONITOR_LINK_GROUP") == {}

        result = self.invoke(db, ["add", "n" * 129])
        assert result.exit_code == 1
        assert "group name must be 1..128 characters" in _full_output(result)

        result = self.invoke(db, ["add", ""])
        assert result.exit_code == 1
        assert "group name must be 1..128 characters" in _full_output(result)

        # re.match would let a trailing newline slip through '$'
        result = self.invoke(db, ["add", "mlg1\n"])
        assert result.exit_code == 1
        assert "group name allows only alphanumerics, '_' and '-'" in _full_output(result)

        result = self.invoke(db, ["delete", "bad|name"])
        assert result.exit_code == 1
        assert "group name allows only alphanumerics, '_' and '-'" in _full_output(result)

        assert self.invoke(db, ["add", "G-1_x"]).exit_code == 0

    def test_description_length_unified(self):
        """The add and description update paths enforce the same 1..255 rule,
        including the empty value."""
        db = self.make_db()
        result = self.invoke(db, ["add", "mlg1", "--description", "d" * 256])
        assert result.exit_code == 1
        assert "description must be 1..255 characters" in _full_output(result)

        result = self.invoke(db, ["add", "mlg1", "--description", ""])
        assert result.exit_code == 1
        assert "description must be 1..255 characters" in _full_output(result)

        self.invoke(db, ["add", "mlg1"])
        result = self.invoke(db, ["description", "mlg1", "d" * 256])
        assert result.exit_code == 1
        assert "description must be 1..255 characters" in _full_output(result)
        assert "description" not in db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")

        result = self.invoke(db, ["description", "mlg1", "d" * 255])
        assert result.exit_code == 0
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")["description"] == "d" * 255

    def test_member_propagation_enable_disable(self):
        """member-propagation enable/disable stores true/false on an existing
        group; the field stays unset until first used (daemon defaults true)."""
        db = self.make_db()
        self.invoke(db, ["add", "mlg1", "--monitored-links", "Ethernet0",
                         "--managed-links", "Ethernet4"])
        assert "member-propagation" not in db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")

        result = self.invoke(db, ["member-propagation", "mlg1", "disable"])
        assert result.exit_code == 0
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")["member-propagation"] == "false"

        result = self.invoke(db, ["member-propagation", "mlg1", "enable"])
        assert result.exit_code == 0
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")["member-propagation"] == "true"
        assert db.cfgdb.get_entry("MONITOR_LINK_GROUP", "mlg1")["managed-links"] == "Ethernet4"

    def test_member_propagation_validation(self):
        """Unknown values are rejected by the choice; unknown groups by
        require_group; a bad group name by validate_group_name."""
        db = self.make_db()

        result = self.invoke(db, ["member-propagation", "mlg1", "bogus"])
        assert result.exit_code == 2

        result = self.invoke(db, ["member-propagation", "nosuch", "enable"])
        assert result.exit_code == 1
        assert "does not exist" in _full_output(result)

        result = self.invoke(db, ["member-propagation", "bad|name", "enable"])
        assert result.exit_code == 1
        assert "group name allows only alphanumerics, '_' and '-'" in _full_output(result)

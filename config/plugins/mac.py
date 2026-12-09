#
# 'mac' group ('config mac ...')
#

import click

from swsscommon.swsscommon import ConfigDBConnector

# CONFIG_DB SWITCH|switch and its FDB aging time field (seconds; 0 disables aging)
CFG_SWITCH_TABLE_NAME = "SWITCH"
CFG_SWITCH_KEY = "switch"
CFG_SWITCH_FDB_AGING_TIME = "fdb_aging_time"
FDB_AGING_TIME_MIN = 0
FDB_AGING_TIME_MAX = 1000000


def set_fdb_aging_time(config_db, aging_time):
    """Set fdb_aging_time in CONFIG_DB SWITCH|switch (mod_entry preserves other fields)."""
    config_db.mod_entry(CFG_SWITCH_TABLE_NAME, CFG_SWITCH_KEY,
                        {CFG_SWITCH_FDB_AGING_TIME: str(aging_time)})


@click.group()
def mac():
    """Configure MAC address table"""
    pass


@mac.command('aging-time')
@click.argument('aging_time', metavar='<aging-time>', type=click.IntRange(FDB_AGING_TIME_MIN, FDB_AGING_TIME_MAX))
def aging_time(aging_time):
    """Set FDB aging time in seconds (0 disables aging)"""
    config_db = ConfigDBConnector()
    config_db.connect()
    set_fdb_aging_time(config_db, aging_time)


def register(cli):
    """Register the 'mac' command group in the root CLI."""
    if mac.name in cli.commands:
        raise Exception("{} already exists in CLI".format(mac.name))
    cli.add_command(mac)

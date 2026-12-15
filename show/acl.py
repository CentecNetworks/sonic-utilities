import click
from sonic_py_common import multi_asic
import utilities_common.cli as clicommon


#
# 'acl' group ###
#

@click.group(cls=clicommon.AliasedGroup)
def acl():
    """Show ACL related information"""
    pass


# 'rule' subcommand  ("show acl rule")
@acl.command()
@click.argument('table_name', required=False)
@click.argument('rule_id', required=False)
@click.option('--json', 'json_output', is_flag=True,
              help="Print the rules in JSON (raw DB values; CONFIG_DB entries merged with APPL_DB-only rules)")
@click.option('-n', '--namespace', help='Namespace name',
              type=click.Choice(multi_asic.get_namespace_list()))
@click.option('--verbose', is_flag=True, help="Enable verbose output")
def rule(table_name, rule_id, json_output, namespace, verbose):
    """Show existing ACL rules"""
    cmd = ['acl-loader', 'show', 'rule']

    if table_name is not None:
        cmd += [str(table_name)]

    if rule_id is not None:
        cmd += [str(rule_id)]

    if json_output:
        cmd += ['--json']

    if namespace:
        cmd += ['-n', namespace]

    clicommon.run_command(cmd, display_cmd=verbose)


# 'table' subcommand  ("show acl table")
@acl.command()
@click.argument('table_name', required=False)
@click.option('-n', '--namespace', help='Namespace name',
              type=click.Choice(multi_asic.get_namespace_list()))
@click.option('--verbose', is_flag=True, help="Enable verbose output")
def table(table_name, namespace, verbose):
    """Show existing ACL tables"""
    cmd = ['acl-loader', 'show', 'table']

    if table_name is not None:
        cmd += [str(table_name)]

    if namespace:
        cmd += ['-n', namespace]

    clicommon.run_command(cmd, display_cmd=verbose)

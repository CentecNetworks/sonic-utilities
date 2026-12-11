"""
Auto-generated show CLI plugin.


"""

import click
import tabulate
import natsort
import utilities_common.cli as clicommon





def format_attr_value(entry, attr):
    """ Helper that formats attribute to be presented in the table output.

    Args:
        entry (Dict[str, str]): CONFIG DB entry configuration.
        attr (Dict): Attribute metadata.

    Returns:
        str: formatted attribute value.
    """

    if attr["is-leaf-list"]:
        return "\n".join(entry.get(attr["name"], []))
    return entry.get(attr["name"], "N/A")


def format_group_value(entry, attrs):
    """ Helper that formats grouped attribute to be presented in the table output.

    Args:
        entry (Dict[str, str]): CONFIG DB entry configuration.
        attrs (List[Dict]): Attributes metadata that belongs to the same group.

    Returns:
        str: formatted group attributes.
    """

    data = []
    for attr in attrs:
        if entry.get(attr["name"]):
            data.append((attr["name"] + ":", format_attr_value(entry, attr)))
    return tabulate.tabulate(data, tablefmt="plain")




















@click.group(name="ldap-server",
             cls=clicommon.AliasedGroup,
             invoke_without_command=True)
@clicommon.pass_db
def LDAP_SERVER(db):
    """ An LDAP server entry identified by hostname or IP address. """

    header = [
"HOSTNAME",
"PRIORITY",
]

    body = []

    table = db.cfgdb.get_table("LDAP_SERVER")
    for key in natsort.natsorted(table):
        entry = table[key]
        if not isinstance(key, tuple):
            key = (key,)

        row = [*key] + [
    format_attr_value(
        entry,
        {'name': 'priority', 'description': 'Server selection priority; higher values are tried first.', 'is-leaf-list': False, 'is-mandatory': False}
    ),
]

        body.append(row)

    click.echo(tabulate.tabulate(body, header))





@click.group(name="ldap",
             cls=clicommon.AliasedGroup)
def LDAP():
    """ Global LDAP client configuration parameters. """

    pass



@LDAP.command(name="global")
@clicommon.pass_db
def LDAP_global(db):
    """ Global LDAP connection and authentication settings. """

    header = [
"BIND DN",
"BIND PASSWORD",
"BIND TIMEOUT",
"VERSION",
"BASE DN",
"PORT",
"TIMEOUT",
]

    body = []

    table = db.cfgdb.get_table("LDAP")
    entry = table.get("global", {})
    row = [
    format_attr_value(
        entry,
        {'name': 'bind_dn', 'description': 'Distinguished name used to bind to the LDAP server.', 'is-leaf-list': False, 'is-mandatory': False}
    ),
    format_attr_value(
        entry,
        {'name': 'bind_password', 'description': 'Password used to authenticate the bind DN with the LDAP server.', 'is-leaf-list': False, 'is-mandatory': False}
    ),
    format_attr_value(
        entry,
        {'name': 'bind_timeout', 'description': 'Timeout in seconds for LDAP bind operations.', 'is-leaf-list': False, 'is-mandatory': False}
    ),
    format_attr_value(
        entry,
        {'name': 'version', 'description': 'LDAP protocol version to use when communicating with the server.', 'is-leaf-list': False, 'is-mandatory': False}
    ),
    format_attr_value(
        entry,
        {'name': 'base_dn', 'description': 'Base distinguished name for LDAP user searches.', 'is-leaf-list': False, 'is-mandatory': False}
    ),
    format_attr_value(
        entry,
        {'name': 'port', 'description': 'TCP port to communicate with LDAP server', 'is-leaf-list': False, 'is-mandatory': False}
    ),
    format_attr_value(
        entry,
        {'name': 'timeout', 'description': 'Timeout in seconds for LDAP search and query operations.', 'is-leaf-list': False, 'is-mandatory': False}
    ),
]

    body.append(row)
    click.echo(tabulate.tabulate(body, header))





def register(cli):
    """ Register new CLI nodes in root CLI.

    Args:
        cli (click.core.Command): Root CLI node.
    Raises:
        Exception: when root CLI already has a command
                   we are trying to register.
    """
    cli_node = LDAP_SERVER
    if cli_node.name in cli.commands:
        raise Exception(f"{cli_node.name} already exists in CLI")
    cli.add_command(LDAP_SERVER)
    cli_node = LDAP
    if cli_node.name in cli.commands:
        raise Exception(f"{cli_node.name} already exists in CLI")
    cli.add_command(LDAP)


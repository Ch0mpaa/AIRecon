"""Ported from upstream AutoRecon default-plugins/nmap-mssql.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapMSSQL(NmapScriptScan):
    name = "Nmap MSSQL"
    tags = ('default', 'safe', 'databases')
    matchers = (('^mssql', False), ('^ms\\-sql', False),)
    script = 'banner,(ms-sql* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'mssql_nmap'

    manual_entries = (
        ("(sqsh) interactive database shell:",
         "sqsh -U <username> -P <password> -S {address}:{port}"),
    )
    manual_ipv4_only = True

    def _script_args(self, service):
        return (("mssql.instance-port={port},mssql.username=sa,"
                 "mssql.password=sa"),)

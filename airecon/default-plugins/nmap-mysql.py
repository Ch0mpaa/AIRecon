"""Ported from upstream AutoRecon default-plugins/nmap-mysql.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapMYSQL(NmapScriptScan):
    name = "Nmap MYSQL"
    tags = ('default', 'safe', 'databases')
    matchers = (('^mysql', False),)
    script = 'banner,(mysql* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'mysql_nmap'

    manual_entries = (
        ("(sqsh) interactive database shell:",
         "sqsh -U <username> -P <password> -S {address}:{port}"),
    )
    manual_ipv4_only = True

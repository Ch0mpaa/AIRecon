"""Ported from upstream AutoRecon default-plugins/nmap-cassandra.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapCassandra(NmapScriptScan):
    name = "Nmap Cassandra"
    tags = ('default', 'safe', 'cassandra')
    matchers = (('^apani1', False),)
    script = 'banner,(cassandra* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'cassandra_nmap'

"""Ported from upstream AutoRecon default-plugins/nmap-mongodb.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapMongoDB(NmapScriptScan):
    name = "Nmap MongoDB"
    tags = ('default', 'safe', 'databases')
    matchers = (('^mongod', False),)
    script = 'banner,(mongodb* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'mongodb_nmap'

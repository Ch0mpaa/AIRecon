"""Ported from upstream AutoRecon default-plugins/nmap-snmp.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapSNMP(NmapScriptScan):
    name = "Nmap SNMP"
    tags = ('default', 'safe', 'snmp')
    matchers = (('^snmp', False),)
    script = 'banner,(snmp* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'snmp-nmap'

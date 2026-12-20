"""Ported from upstream AutoRecon default-plugins/nmap-cups.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapCUPS(NmapScriptScan):
    name = "Nmap CUPS"
    tags = ('default', 'safe', 'cups')
    matchers = (('^ipp', False),)
    script = 'banner,(cups* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'cups_nmap'

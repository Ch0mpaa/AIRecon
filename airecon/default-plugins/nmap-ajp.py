"""Ported from upstream AutoRecon default-plugins/nmap-ajp.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapAJP(NmapScriptScan):
    name = "Nmap AJP"
    tags = ('default', 'safe', 'ajp')
    matchers = (('^ajp13', False),)
    script = 'banner,(ajp-* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'ajp_nmap'

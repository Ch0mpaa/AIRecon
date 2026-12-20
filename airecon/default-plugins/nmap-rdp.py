"""Ported from upstream AutoRecon default-plugins/nmap-rdp.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapRDP(NmapScriptScan):
    name = "Nmap RDP"
    tags = ('default', 'safe', 'rdp')
    matchers = (('^rdp', False), ('^ms\\-wbt\\-server', False), ('^ms\\-term\\-serv', False),)
    script = 'banner,(rdp* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'rdp_nmap'

"""Ported from upstream AutoRecon default-plugins/nmap-finger.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapFinger(NmapScriptScan):
    name = "Nmap finger"
    tags = ('default', 'safe', 'finger')
    matchers = (('^finger', False),)
    script = 'banner,finger'
    outfile = 'finger_nmap'

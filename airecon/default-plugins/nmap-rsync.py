"""Ported from upstream AutoRecon default-plugins/nmap-rsync.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapRsync(NmapScriptScan):
    name = "Nmap Rsync"
    tags = ('default', 'safe', 'rsync')
    matchers = (('^rsync', False),)
    script = 'banner,(rsync* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'rsync_nmap'

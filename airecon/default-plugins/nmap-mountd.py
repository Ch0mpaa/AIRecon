"""Ported from upstream AutoRecon default-plugins/nmap-mountd.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapMountd(NmapScriptScan):
    name = "Nmap Mountd"
    tags = ('default', 'safe', 'nfs')
    matchers = (('^mountd', False),)
    script = 'banner,nfs* and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'mountd_nmap'

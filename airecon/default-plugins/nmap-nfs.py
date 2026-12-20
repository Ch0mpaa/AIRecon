"""Ported from upstream AutoRecon default-plugins/nmap-nfs.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapNFS(NmapScriptScan):
    name = "Nmap NFS"
    tags = ('default', 'safe', 'nfs')
    matchers = (('^nfs', False), ('^rpcbind', False),)
    script = 'banner,(rpcinfo or nfs*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'nfs_nmap'

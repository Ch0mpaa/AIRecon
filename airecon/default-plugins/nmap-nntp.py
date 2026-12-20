"""Ported from upstream AutoRecon default-plugins/nmap-nntp.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapNNTP(NmapScriptScan):
    name = "Nmap NNTP"
    tags = ('default', 'safe', 'nntp')
    matchers = (('^nntp', False),)
    script = 'banner,nntp-ntlm-info'
    outfile = 'nntp_nmap'

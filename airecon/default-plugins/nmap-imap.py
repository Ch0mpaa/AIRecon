"""Ported from upstream AutoRecon default-plugins/nmap-imap.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapIMAP(NmapScriptScan):
    name = "Nmap IMAP"
    tags = ('default', 'safe', 'imap', 'email')
    matchers = (('^imap', False),)
    script = 'banner,(imap* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'imap_nmap'

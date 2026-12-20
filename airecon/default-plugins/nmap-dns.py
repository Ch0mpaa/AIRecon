"""Ported from upstream AutoRecon default-plugins/nmap-dns.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapDNS(NmapScriptScan):
    name = "Nmap DNS"
    tags = ('default', 'safe', 'dns')
    matchers = (('^domain', False),)
    script = 'banner,(dns* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'dns_nmap'

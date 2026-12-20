"""Ported from upstream AutoRecon default-plugins/nmap-ntp.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapNTP(NmapScriptScan):
    name = "Nmap NTP"
    tags = ('default', 'safe', 'ntp')
    matchers = (('^ntp', False),)
    script = 'banner,(ntp* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'ntp_nmap'

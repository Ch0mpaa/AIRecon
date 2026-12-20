"""Ported from upstream AutoRecon default-plugins/nmap-tftp.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapTFTP(NmapScriptScan):
    name = "Nmap TFTP"
    tags = ('default', 'safe', 'tftp')
    matchers = (('^tftp', False),)
    script = 'banner,tftp-enum'
    outfile = ('tftp-nmap', 'tftp_nmap')

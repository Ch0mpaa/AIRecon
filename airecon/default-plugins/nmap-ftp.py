"""Ported from upstream AutoRecon default-plugins/nmap-ftp.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapFTP(NmapScriptScan):
    name = "Nmap FTP"
    tags = ('default', 'safe', 'ftp')
    matchers = (('^ftp', False), ('^ftp\\-data', False),)
    script = 'banner,(ftp* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'ftp_nmap'

"""Ported from upstream AutoRecon default-plugins/nmap-telnet.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapTelnet(NmapScriptScan):
    name = "Nmap Telnet"
    tags = ('default', 'safe', 'telnet')
    matchers = (('^telnet', False),)
    script = 'banner,telnet-encryption,telnet-ntlm-info'
    outfile = ('telnet-nmap', 'telnet_nmap')

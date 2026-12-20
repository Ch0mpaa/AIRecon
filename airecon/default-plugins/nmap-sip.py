"""Ported from upstream AutoRecon default-plugins/nmap-sip.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapSIP(NmapScriptScan):
    name = "Nmap SIP"
    tags = ('default', 'safe', 'sip')
    matchers = (('^asterisk', False), ('^sip', False),)
    script = 'banner,sip-enum-users,sip-methods'
    outfile = 'sip_nmap'

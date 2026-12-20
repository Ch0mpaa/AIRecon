"""Ported from upstream AutoRecon default-plugins/nmap-smb.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapSMB(NmapScriptScan):
    name = "Nmap SMB"
    tags = ('default', 'safe', 'smb', 'active-directory')
    matchers = (('^smb', False), ('^microsoft\\-ds', False), ('^netbios', False),)
    script = 'banner,(nbstat or smb* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'smb_nmap'

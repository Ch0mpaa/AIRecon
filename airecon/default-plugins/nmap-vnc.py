"""Ported from upstream AutoRecon default-plugins/nmap-vnc.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapVNC(NmapScriptScan):
    name = "Nmap VNC"
    tags = ('default', 'safe', 'vnc')
    matchers = (('^vnc', False),)
    script = 'banner,(vnc* or realvnc* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'vnc_nmap'

    def _script_args(self, service):
        return ("unsafe=1",)

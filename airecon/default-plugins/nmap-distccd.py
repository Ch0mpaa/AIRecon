"""Ported from upstream AutoRecon default-plugins/nmap-distccd.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapDistccd(NmapScriptScan):
    name = "Nmap distccd"
    tags = ('default', 'safe', 'distccd')
    matchers = (('^distccd', False),)
    script = 'banner,distcc-cve2004-2687'
    outfile = 'distcc_nmap'

    def _script_args(self, service):
        return ("distcc-cve2004-2687.cmd=id",)

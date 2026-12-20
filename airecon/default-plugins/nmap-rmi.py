"""Ported from upstream AutoRecon default-plugins/nmap-rmi.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapRMI(NmapScriptScan):
    name = "Nmap RMI"
    tags = ('default', 'safe', 'rmi')
    matchers = (('^java\\-rmi', False), ('^rmiregistry', False),)
    script = 'banner,rmi-vuln-classloader,rmi-dumpregistry'
    outfile = 'rmi_nmap'

"""Ported from upstream AutoRecon default-plugins/nmap-ssh.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapSSH(NmapScriptScan):
    name = "Nmap SSH"
    tags = ('default', 'safe', 'ssh')
    matchers = (('^ssh', False),)
    script = 'banner,ssh2-enum-algos,ssh-hostkey,ssh-auth-methods'
    outfile = 'ssh_nmap'

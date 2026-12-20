"""Ported from upstream AutoRecon default-plugins/nmap-ldap.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapLDAP(NmapScriptScan):
    name = "Nmap LDAP"
    tags = ('default', 'safe', 'ldap', 'active-directory')
    matchers = (('^ldap', False),)
    script = 'banner,(ldap* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'ldap_nmap'

"""Ported from upstream AutoRecon default-plugins/nmap-kerberos.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapKerberos(NmapScriptScan):
    name = "Nmap Kerberos"
    tags = ('default', 'safe', 'kerberos', 'active-directory')
    matchers = (('^kerberos', False), ('^kpasswd', False),)
    script = 'banner,krb5-enum-users'
    outfile = 'kerberos_nmap'

    def _script_args(self, service):
        """Upstream: realm/userdb args only when both globals are set."""
        domain = self.get_global("domain")
        wordlist = self.get_global("username-wordlist")
        if domain and wordlist:
            return (f"krb5-enum-users.realm={domain},userdb={wordlist}",)
        return ()

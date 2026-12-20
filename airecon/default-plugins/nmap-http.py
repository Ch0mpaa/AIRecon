"""Ported from upstream AutoRecon default-plugins/nmap-http.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapHTTP(NmapScriptScan):
    name = "Nmap HTTP"
    tags = ('default', 'safe', 'http')
    matchers = (('^http', False), ('^nacn_http$', True),)
    script = 'banner,(http* or ssl*) and not (brute or broadcast or dos or external or http-slowloris* or fuzzer)'
    outfile = '{http_scheme}_nmap'

    extra_patterns = (
        r"Server: ([^\n]+)",
        r"WebDAV is ENABLED",
    )

"""Ported from upstream AutoRecon default-plugins/nmap-pop3.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapPOP3(NmapScriptScan):
    name = "Nmap POP3"
    tags = ('default', 'safe', 'pop3', 'email')
    matchers = (('^pop3', False),)
    script = 'banner,(pop3* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'pop3_nmap'

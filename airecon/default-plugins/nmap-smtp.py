"""Ported from upstream AutoRecon default-plugins/nmap-smtp.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapSMTP(NmapScriptScan):
    name = "Nmap SMTP"
    tags = ('default', 'safe', 'smtp', 'email')
    matchers = (('^smtp', False),)
    script = 'banner,(smtp* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'smtp_nmap'

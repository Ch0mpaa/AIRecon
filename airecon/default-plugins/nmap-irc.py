"""Ported from upstream AutoRecon default-plugins/nmap-irc.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

import shlex

from airecon.nmap_plugins import NmapScriptScan


class NmapIrc(NmapScriptScan):
    name = "Nmap IRC"
    tags = ('default', 'safe', 'irc')
    matchers = (('^irc', False),)
    outfile = 'irc_nmap'

    def build_command(self, service):
        """Upstream argument order: the script list is passed directly and
        -p follows the output file arguments."""
        argv = ["nmap"]
        extra = self.get_global("nmap_extra", "")
        if extra:
            argv.extend(shlex.split(extra))
        base = self._resolve_outfile(service, self.outfile)
        argv.extend([
            "-sV",
            "--script",
            "irc-botnet-channels,irc-info,irc-unrealircd-backdoor",
            "-oN", str(service.scan_dir / f"{base}.txt"),
            "-oX", str(service.scan_dir / "xml" / f"{base}.xml"),
            "-p", str(service.port),
            service.host,
        ])
        return argv

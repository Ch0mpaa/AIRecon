"""Ported from upstream AutoRecon default-plugins/nmap-oracle.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapOracle(NmapScriptScan):
    name = "Nmap Oracle"
    tags = ('default', 'safe', 'databases')
    matchers = (('^oracle', False),)
    script = 'banner,(oracle* or ssl*) and not (brute or broadcast or dos or external or fuzzer)'
    outfile = 'oracle_nmap'

    manual_entries = (
        ("Brute-force SIDs using Nmap:",
         ('nmap {nmap_extra} -sV -p {port} --script="banner,oracle-sid-brute" '
          '-oN "{scandir}/{protocol}_{port}_oracle_sid-brute_nmap.txt" '
          '-oX "{scandir}/xml/{protocol}_{port}_oracle_sid-brute_nmap.xml" '
          "{address}")),
    )

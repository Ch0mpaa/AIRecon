"""Ported from upstream AutoRecon default-plugins/nmap-msrpc.py.

Upstream AutoRecon (c) Tib3rius, GPLv3: https://github.com/Tib3rius/AutoRecon
Declarative subclass: all behavior lives in airecon.nmap_plugins.
"""

from airecon.nmap_plugins import NmapScriptScan


class NmapRPC(NmapScriptScan):
    name = "Nmap MSRPC"
    tags = ('default', 'rpc')
    matchers = (('^msrpc', False), ('^rpcbind', False), ('^erpc', False),)
    script = 'banner,msrpc-enum,rpc-grind,rpcinfo'
    outfile = 'rpc_nmap'

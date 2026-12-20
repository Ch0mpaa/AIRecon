from airecon.plugins import ServiceScan


class RPCClient(ServiceScan):
    """Manual-only port of upstream AutoRecon's rpcclient plugin."""

    def __init__(self):
        super().__init__()
        self.name = "rpcclient"
        self.tags = ("default", "safe", "rpc")
        self.match_service_name("^msrpc")
        self.match_service_name("^rpcbind")
        self.match_service_name("^erpc")

    def manual(self, service, plugin_was_run):
        service.add_manual_command("RPC Client:",
            'rpcclient -p {port} -U "" {address}')

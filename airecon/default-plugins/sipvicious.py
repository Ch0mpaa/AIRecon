from airecon.plugins import ServiceScan


class SIPVicious(ServiceScan):
    """Manual-only port of upstream AutoRecon's sipvicious plugin."""

    def __init__(self):
        super().__init__()
        self.name = "SIPVicious"
        self.tags = ["default", "safe", "sip"]
        self.match_service_name("^asterisk")
        self.match_service_name("^sip")

    def manual(self, service, plugin_was_run):
        # Upstream restricts svwar to IPv4 targets.
        if ":" not in service.host:
            service.add_manual_command("svwar:",
                "svwar -D -m INVITE -p {port} {address}")

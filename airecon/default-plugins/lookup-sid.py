from airecon.plugins import ServiceScan


class LookupSID(ServiceScan):
    """Manual-only port of upstream AutoRecon's lookup-sid plugin."""

    def __init__(self):
        super().__init__()
        self.name = "lookupsid"
        self.tags = ("default", "safe", "active-directory")
        self.match_service_name("^microsoft\\-ds")
        self.match_port(445)

    def manual(self, service, plugin_was_run):
        service.add_manual_command("Lookup SIDs",
            "impacket-lookupsid '[username]:[password]@{address}'")

from airecon.plugins import ServiceScan

_USERNAMES = "/usr/share/seclists/Usernames/top-usernames-shortlist.txt"
_PASSWORDS = "/usr/share/seclists/Passwords/darkweb2017-top100.txt"


class BruteforceSMB(ServiceScan):
    """Manual-only port of upstream AutoRecon's bruteforce-smb plugin.

    Upstream pairs (tcp/445, ^microsoft-ds) and (tcp/139, ^netbios); our
    matcher API has a single port allow-list, so both name matchers and both
    ports are registered without per-name port pairing.
    """

    def __init__(self):
        super().__init__()
        self.name = "Bruteforce SMB"
        self.tags = ["default", "safe", "active-directory"]
        self.match_service_name("^microsoft\\-ds")
        self.match_service_name("^netbios")
        self.match_port(445, 139)

    def manual(self, service, plugin_was_run):
        service.add_manual_command("Bruteforce SMB",
            'crackmapexec smb {address} --port={port} -u "'
            + self.get_global("username_wordlist", default=_USERNAMES)
            + '" -p "' + self.get_global("password_wordlist", default=_PASSWORDS)
            + '"')

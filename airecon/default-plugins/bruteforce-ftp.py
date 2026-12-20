from airecon.plugins import ServiceScan

_USERNAMES = "/usr/share/seclists/Usernames/top-usernames-shortlist.txt"
_PASSWORDS = "/usr/share/seclists/Passwords/darkweb2017-top100.txt"


class BruteforceFTP(ServiceScan):
    """Manual-only port of upstream AutoRecon's bruteforce-ftp plugin."""

    def __init__(self):
        super().__init__()
        self.name = "Bruteforce FTP"
        self.tags = ("default", "ftp")
        self.match_service_name("^ftp")
        self.match_service_name("^ftp\\-data")

    def manual(self, service, plugin_was_run):
        service.add_manual_commands("Bruteforce logins:", [
            'hydra -L "' + self.get_global("username_wordlist", default=_USERNAMES)
            + '" -P "' + self.get_global("password_wordlist", default=_PASSWORDS)
            + '" -e nsr -s {port} -o "{scandir}/{protocol}_{port}_ftp_hydra.txt"'
            " ftp://{addressv6}",
            'medusa -U "' + self.get_global("username_wordlist", default=_USERNAMES)
            + '" -P "' + self.get_global("password_wordlist", default=_PASSWORDS)
            + '" -e ns -n {port} -O "{scandir}/{protocol}_{port}_ftp_medusa.txt"'
            " -M ftp -h {addressv6}",
        ])

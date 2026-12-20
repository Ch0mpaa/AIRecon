from airecon.plugins import ServiceScan


class DnsReconSubdomainBruteforce(ServiceScan):
    """Manual-only port of upstream AutoRecon's
    dnsrecon-subdomain-bruteforce plugin (upstream slug: dnsrecon-brute)."""

    def __init__(self):
        super().__init__()
        self.name = "DnsRecon Bruteforce Subdomains"
        self.tags = ("default", "safe", "long", "dns")
        self.match_service_name("^domain")

    def manual(self, service, plugin_was_run):
        domain_name = "<DOMAIN-NAME>"
        domain = self.get_global("domain")
        if domain:
            domain_name = domain
        service.add_manual_command(
            "Use dnsrecon to bruteforce subdomains of a DNS domain.",
            "dnsrecon -n {address} -d " + domain_name
            + " -D /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt"
            + " -t brt 2>&1 | tee {scandir}/{protocol}_{port}_dnsrecon_subdomain_bruteforce.txt")

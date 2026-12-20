# AutoRecon Feature-Parity Matrix — Phase 1 Audit

This document is the exhaustive audit of upstream AutoRecon required by the AIRecon master
specification (Phase 1). AutoRecon is the functional baseline: AIRecon must extend it, not
replace traditional capabilities with AI-only features. Every upstream capability identified
below carries an explicit disposition — nothing is silently omitted.

- **Upstream audited:** https://github.com/AutoRecon/AutoRecon @ commit `bf40763dcc58f547680645616b1ee4155baf2e7a` (shallow clone, 102 files)
- **Upstream license:** GNU GPL v3 (full text in upstream `LICENSE`); author: Tib3rius
- **AIRecon baseline audited:** v0.1.0 @ `7ff70b2` (pure-Python asyncio scanner, 13 plugins)

## Disposition legend

| Code | Meaning |
|---|---|
| PARITY | AIRecon has the capability today |
| PARTIAL | AIRecon has a version of it; the delta is named |
| ADAPTER | Upstream capability is external-tool-backed; AIRecon will drive the same tool when the operator provides it, with a pure-Python fallback where feasible |
| REUSE | Upstream GPLv3 code will be reused/integrated directly, with copyright notices preserved |
| PLANNED | Gap with a build plan in a named phase |
| DIFFERENT | Intentionally different design; the reason is stated |

## License compliance

1. Both projects are GPL-3.0(-or-later); reuse and integration of upstream code is
   license-compatible.
2. Any reused upstream code keeps its original copyright notice and a provenance comment
   naming the upstream file and commit.
3. README and docs credit AutoRecon, Tib3rius, and the upstream project explicitly, and
   state that AIRecon is an extension, not a fork endorsed by the upstream author.
4. Upstream's bundled wordlist (`autorecon/wordlists/dirbuster.txt`) is only redistributed
   if its own license permits; otherwise referenced, not copied.
5. This matrix itself is an audit artifact; it quotes upstream behavior factually with
   file references.

## Upstream architecture summary (verified)

- Entry: `autorecon.py` → `autorecon/main.py` (1,653 lines). Plugin base classes in
  `autorecon/plugins.py`; `Target`/`Service` in `autorecon/targets.py`; stream/pattern
  machinery in `autorecon/io.py`; config registry in `autorecon/config.py`.
- Plugin types: `PortScan` (tcp/udp), `ServiceScan`, `Report`. 83 default plugins
  (4 PortScan, 77 ServiceScan, 2 Report). 70 plugins are runnable; 13 are manual-only.
- Commands are shell templates executed via `asyncio.create_subprocess_shell`
  (`plugins.py:359`), with variables `{address} {addressv6} {ipaddress} {scandir}
  {protocol} {port} {name} {http_scheme} {nmap_extra}` resolved from the target/service
  (`targets.py:127-176`).
- Services are extracted from live nmap output by regex
  (`^(?P<port>\d+)\/(?P<protocol>(tcp|udp))(.*)open(\s*)(?P<service>[\w\-\/]+)...`,
  `plugins.py:283-300`); `secure` is inferred from `ssl`/`tls` in the service name.
- Concurrency: service semaphore `max_scans` (default 50), port-scan semaphore
  `max_port_scans` (default `max_scans/5`), with a sharing algorithm
  (`get_semaphore`, `main.py:235-268`) and initial target batch sizing
  `ceil(max_port_scans / port_scan_plugin_count)` (`main.py:1517`).
- Pattern extraction: global patterns from `global.toml` `[[pattern]]` entries plus
  per-plugin `add_pattern`; every stream line is matched and hits are appended to
  `scans/_patterns.log` (`io.py:115-160`).
- Output tree per target (`main.py:472-507`): `results/<address>/` with `scans/`
  (+`xml/`), per-service `scans/<proto><port>/` (+`xml/`), `exploit/`, `loot/`,
  `report/` (`local.txt`, `proof.txt`, `screenshots/`), `report/notes.txt`
  (service inventory lines), `scans/_commands.log`, `scans/_errors.log`,
  `scans/_manual_commands.txt`, `scans/_patterns.log`.
- Reports: `Report` plugins run over all completed targets at the end
  (`main.py:1616`); defaults are Markdown (per-target command+output aggregation,
  `reporting-markdown.py`) and CherryTree (`report.xml.ctd`).
- Cancellation: SIGINT handler cancels all tasks and SIGKILLs the full process tree via
  psutil (`main.py:98-127`).

## A. Traditional infrastructure enumeration

| Capability | Upstream (evidence) | AIRecon v0.1.0 | Disposition / plan |
|---|---|---|---|
| Top-TCP port scan | `portscan-top-tcp-ports.py` → nmap `-sV -sC --version-all --top-ports` | Built-in asyncio connect scan, ~190 curated ports incl. AI ports | PARTIAL — no service-version detection, no script scan. ADAPTER: nmap-backed scan path when nmap present (P2); pure-Python path retained |
| All-TCP-ports scan | `portscan-all-tcp-ports.py` → nmap `-p-` | Built-in 1-65535 plugin | PARTIAL — same adapter plan (P2) |
| UDP port scan | `portscan-top-100-udp-ports.py` → nmap `-sU --top-ports 100` | None | PLANNED (P2) — nmap `-sU` adapter + UDP-aware service model |
| Guess/other port strategies | `portscan-guess-tcp-ports.py` (tag `guess-port-scan`, off by default) | None | PLANNED (P3) — follows UDP/port-strategy work |
| Service identification | nmap `-sV` output parsed live by regex (`plugins.py:283`); WinRM override via HTTP 405/401 probe (`portscan-top-tcp-ports.py:24-35`) | HTTP/HTTPS probe, banner grab, known-port table | PARTIAL — ADAPTER (P2): nmap `-sV` XML/stdout parser; keep built-in probes as fallback |
| Secure/insecure classification | `ssl`/`tls` in service name (`plugins.py:291`) | http-scheme probe result | PARTIAL — align classification rules with upstream (P2) |
| Hostname resolution | `socket.gethostbyname` at target parse (`main.py:1460-1475`) | Hostname passed through unresolved | DIFFERENT — resolution deferred to connect time; documented. Revisit in P2 scope enforcement |
| IPv6 | `-6` nmap extra, bracketed addresses, `IPv6Address` targets (`targets.py`, `main.py:1414`) | Not handled | PLANNED (P3) |
| Target sources | CLI args + `--target-file` (`main.py:875`) | CLI args only | PARTIAL — target file PLANNED (P2) |
| CIDR/range expansion | Full CIDR host enumeration (`main.py:1421-1440`) | CIDR + ranges capped at 4096 hosts | PARTIAL — cap is a safety limit; make it configurable (P2) |

## B. Plugin architecture

| Capability | Upstream (evidence) | AIRecon v0.1.0 | Disposition / plan |
|---|---|---|---|
| Plugin types | PortScan / ServiceScan / Report (`plugins.py:133-186`) | PortScan / ServiceScan / Report (`plugins.py:189-202`) | PARITY — Report plugins run once over all targets at end of run; per-target reporting stays with the engine's own `report.md` (upstream fires per target too) |
| Python-class plugin files, slug, tags, priority, disabled | `plugins.py:15-30`, registration checks `plugins.py:301-355` | Python-class plugins, slug, tags; no priority/disabled/description | PARTIAL (P2) |
| Matcher semantics | A plugin matches a service if ANY of its matcher entries matches (`main.py:655-670`) | ALL matchers must match | **Semantic bug vs baseline** — fix to OR-across-entries with AND inside an entry (P2) |
| `match_service_name` + negative match | `plugins.py:150-170` | Present (negative too) | PARITY |
| `match_port` / `ignore_ports` | `plugins.py:126-141` | Absent | PLANNED (P2) |
| `require_ssl` | `plugins.py:172-174` | Absent | PLANNED (P2) |
| `run_once` | `plugins.py:176-178` | Absent | PLANNED (P2) |
| Per-plugin instance caps (`max_target_instances`, `max_global_instances`) | `plugins.py:66-67`, CLI `-mpti`/`-mpgi` | Absent | PLANNED (P3, with concurrency work) |
| Plugin `check()` gating | `main.py:1225-1247`, `--ignore-plugin-checks` | Absent | PLANNED (P2) — becomes tool-availability checks for adapters |
| Plugin options via CLI/config (`add_option` family) | `plugins.py:32-95` | `add_option`/`get_option` exist; no CLI surface | PARTIAL (P2) |
| Global options (`global.toml`, `get_global`) | `plugins.py:77-95`, `global.toml` | Absent | PLANNED (P2) |
| Pattern extraction (global + per-plugin) | `global.toml [[pattern]]`, `add_pattern`, `_patterns.log` | Global + plugin pattern lists → findings | PARTIAL — configurable pattern source and parity output file PLANNED (P3) |
| Plugin listing (`-l`) | `main.py:1163-1176` | Absent | PLANNED (P2) |
| Duplicate/protected slug checks | `plugins.py:301-320` | Partial (name uniqueness) | PARTIAL (P2) |

## C. Plugin inventory (all 83 upstream plugins)

AI/AIRecon-relevant rows first, then the traditional inventory. "Runnable" = has a `run`
coroutine; "manual" = generates manual commands only.

### Port scans (4)

| Plugin | Upstream behavior | AIRecon | Disposition |
|---|---|---|---|
| Top TCP Ports | nmap top-1000 `-sV -sC` | Built-in top-~190 connect scan | PARTIAL → ADAPTER (P2) |
| All TCP Ports | nmap `-p-` | Built-in 1-65535 | PARTIAL → ADAPTER (P2) |
| Top 100 UDP Ports | nmap `-sU --top-ports 100` | None | PLANNED (P2) |
| Guess TCP Ports | nmap guess scan, non-default tag | None | PLANNED (P3) |

### AI-specific service scans — retained AIRecon plugins (Phase 2 validates each against fixtures)

| AIRecon plugin | Covers | Upstream equivalent |
|---|---|---|
| AI Header Fingerprint | X-AI-Backend/X-RAG-Provider/X-Kong-* headers | none upstream |
| AI Health Endpoints | /api/health model/rag/mcp flags, secrets | none upstream |
| AI JS Config Mining | apiBase/assistantEndpoint/featureFlags/sk- keys | none upstream |
| OpenAI API Detect | /v1/* enumeration + chat probe | none upstream |
| Inference Server Detect | Ollama/vLLM/TGI/LM Studio/Ray/KoboldCpp | none upstream |
| AI Model Fingerprint | identity/contradiction/cutoff probes | none upstream |
| MCP Enumerate | JSON-RPC initialize/tools/resources/prompts | none upstream |
| A2A Agent Card Discovery | /.well-known/agent.json etc. | none upstream |
| RAG Probe | rag_sources/citations, embeddings endpoints | none upstream |

Disposition: PARITY (retained); P2 adds fixture-based validation for every one of them.

### Traditional service scans (77) — full inventory

| Plugin | Matchers | Tools | Runnable | Disposition |
|---|---|---|---|---|
| bruteforce-ftp | ^ftp, ^ftp-data | (manual: hydra, medusa) | manual | ADAPTER (P3) — manual-command parity first (P2) |
| bruteforce-http | ^http, neg ^nacn_http$ | (manual: hydra, medusa) | manual | ADAPTER (P3) |
| bruteforce-rdp | ^rdp, ^ms-wbt-server, ^ms-term-serv | (manual: hydra, medusa) | manual | ADAPTER (P3) |
| bruteforce-smb | ^smb, ^microsoft-ds, ^netbios | (manual: hydra, medusa) | manual | ADAPTER (P3) |
| bruteforce-ssh | ssh | (manual: hydra, medusa) | manual | ADAPTER (P3) |
| curl-known-security | ^http, neg ^nacn_http$ | curl | yes | ADAPTER (P2) — pure-Python HTTP fallback exists |
| curl-robots | ^http, neg ^nacn_http$ | curl | yes | ADAPTER (P2) — httpx fallback |
| curl | ^http, neg ^nacn_http$ | curl | yes | ADAPTER (P2) |
| dirbuster | ^http, neg ^nacn_http$ | dirb, dirsearch, feroxbuster, ffuf, gobuster | yes | ADAPTER (P2/P3) — no pure-Python fallback yet; bundled wordlist decision required |
| dns-reverse-lookup | ^domain | dig | yes | ADAPTER (P3) |
| dns-zone-transfer | ^domain | dig | yes | ADAPTER (P3) |
| dnsrecon-subdomain-bruteforce | ^domain | (manual: dnsrecon) | manual | ADAPTER (P3) |
| dnsrecon | ^domain | dnsrecon | yes | ADAPTER (P3) |
| enum4linux | ^ldap, ^smb, ^microsoft-ds, ^netbios | enum4linux, enum4linux-ng | yes | ADAPTER (P3) |
| get-arch | ^msrpc | impacket-get-arch | yes | ADAPTER (P3) |
| ldap-search | ^ldap | (manual: ldapsearch) | manual | ADAPTER (P3) |
| lookup-sid | ^smb, ^microsoft-ds, ^netbios | (manual: impacket-lookupsid) | manual | ADAPTER (P3) |
| nbtscan | ^smb, ^microsoft-ds, ^netbios | nbtscan | yes | ADAPTER (P3) |
| nikto | ^http, neg ^nacn_http$ | nikto | yes | ADAPTER (P3) |
| nmap-ajp | ^ajp13 | nmap | yes | ADAPTER (P2) — nmap adapter covers all nmap-* plugins |
| nmap-cassandra | ^apani1 | nmap | yes | ADAPTER (P2) |
| nmap-cups | ^ipp | nmap | yes | ADAPTER (P2) |
| nmap-distccd | ^distccd | nmap | yes | ADAPTER (P2) |
| nmap-dns | ^domain | nmap | yes | ADAPTER (P2) |
| nmap-finger | ^finger | nmap | yes | ADAPTER (P2) |
| nmap-ftp | ^ftp, ^ftp-data | nmap | yes | ADAPTER (P2) |
| nmap-http | ^http, neg ^nacn_http$ | nmap | yes | ADAPTER (P2) |
| nmap-imap | ^imap | nmap | yes | ADAPTER (P2) |
| nmap-irc | ^irc | nmap | yes | ADAPTER (P2) |
| nmap-kerberos | ^kerberos, ^kpasswd | nmap | yes | ADAPTER (P2) |
| nmap-ldap | ^ldap | nmap | yes | ADAPTER (P2) |
| nmap-mongodb | ^mongod | nmap | yes | ADAPTER (P2) |
| nmap-mountd | ^mountd | nmap | yes | ADAPTER (P2) |
| nmap-msrpc | ^msrpc, ^rpcbind, ^erpc | nmap | yes | ADAPTER (P2) |
| nmap-mssql | ^mssql, ^ms-sql | nmap | yes | ADAPTER (P2) |
| nmap-multicast-dns | ^mdns, ^zeroconf | nmap | yes | ADAPTER (P2) |
| nmap-mysql | ^mysql | nmap | yes | ADAPTER (P2) |
| nmap-nfs | ^nfs, ^rpcbind | nmap | yes | ADAPTER (P2) |
| nmap-nntp | ^nntp | nmap | yes | ADAPTER (P2) |
| nmap-ntp | ^ntp | nmap | yes | ADAPTER (P2) |
| nmap-oracle | ^oracle | nmap | yes | ADAPTER (P2) |
| nmap-pop3 | ^pop3 | nmap | yes | ADAPTER (P2) |
| nmap-rdp | ^rdp, ^ms-wbt-server, ^ms-term-serv | nmap | yes | ADAPTER (P2) |
| nmap-redis | ^redis$ | nmap | yes | ADAPTER (P2) |
| nmap-rmi | ^java-rmi, ^rmiregistry | nmap | yes | ADAPTER (P2) |
| nmap-rsync | ^rsync | nmap | yes | ADAPTER (P2) |
| nmap-sip | ^asterisk, ^sip | nmap | yes | ADAPTER (P2) |
| nmap-smb | ^smb, ^microsoft-ds, ^netbios | nmap | yes | ADAPTER (P2) |
| nmap-smtp | ^smtp | nmap | yes | ADAPTER (P2) |
| nmap-snmp | ^snmp | nmap | yes | ADAPTER (P2) |
| nmap-ssh | ^ssh | nmap | yes | ADAPTER (P2) |
| nmap-telnet | ^telnet | nmap | yes | ADAPTER (P2) |
| nmap-tftp | ^tftp | nmap | yes | ADAPTER (P2) |
| nmap-vnc | ^vnc | nmap | yes | ADAPTER (P2) |
| onesixtyone | ^snmp | onesixtyone | yes | ADAPTER (P3) |
| oracle-odat | ^oracle | (manual: odat) | manual | ADAPTER (P3) |
| oracle-patator | ^oracle | (manual: patator) | manual | ADAPTER (P3) |
| oracle-scanner | ^oracle | oscanner | yes | ADAPTER (P3) |
| oracle-tnscmd | ^oracle | tnscmd10g | yes | ADAPTER (P3) |
| redirect-host-discovery | ^http, neg ^nacn_http$ | curl | yes | ADAPTER (P2) |
| redis-cli | ^redis$ | redis-cli | yes | ADAPTER (P3) |
| rpcclient | ^msrpc, ^rpcbind, ^erpc | (manual: rpcclient) | manual | ADAPTER (P3) |
| rpcdump | ^msrpc, ^rpcbind, ^erpc, ^ncacn_http$ | impacket-rpcdump | yes | ADAPTER (P3) |
| rsync-list-files | ^rsync | rsync | yes | ADAPTER (P3) |
| showmount | ^nfs, ^rpcbind | showmount | yes | ADAPTER (P3) |
| sipvicious | ^asterisk, ^sip | (manual: sipvicious) | manual | ADAPTER (P3) |
| smb-vuln | ^smb, ^microsoft-ds, ^netbios (tag `unsafe`) | nmap | yes | ADAPTER (P3) |
| smbclient | ^smb, ^microsoft-ds, ^netbios | smbclient | yes | ADAPTER (P3) |
| smbmap | ^smb, ^microsoft-ds, ^netbios | smbmap | yes | ADAPTER (P3) |
| smtp-user-enum | ^smtp | hydra | yes | ADAPTER (P3) |
| snmpwalk | ^snmp | snmpwalk | yes | ADAPTER (P3) |
| sslscan | ^ssl, ^tls | sslscan | yes | ADAPTER (P3) |
| subdomain-enumeration | ^domain | (tools via global opts) | yes | ADAPTER (P3) |
| virtual-host-enumeration | ^http, neg ^nacn_http$ | (tools via global opts) | yes | ADAPTER (P3) |
| whatweb | ^http, neg ^nacn_http$ | whatweb | yes | ADAPTER (P3) |
| winrm-detection | ^wsman | (detection logic) | yes | ADAPTER (P3) |
| wpscan | ^http, neg ^nacn_http$ | (manual: wpscan) | manual | ADAPTER (P3) |

### Report plugins (2)

| Plugin | Upstream output | Disposition |
|---|---|---|
| reporting-markdown | Aggregated `report.md` per target embedding every command + captured output | ADAPTED (P2 done) — `Reporting (Markdown)` writes a cross-target engagement report (service inventory, findings by severity, recon-graph relationships, coverage stats) only when >1 target, upstream parity; per-target command/output dumps live in each target's `scans/` tree |
| reporting-cherrytree | `report.xml.ctd` CherryTree hierarchy | DIFFERENT — not planned; JSON/Markdown/graph exports supersede it (P4 graph) |

## D. Tool integrations

Upstream shells out to ~30 external tools (see inventory above) and bundles none of them;
its Docker image installs them from Kali repos. AIRecon's founding constraint is the
opposite: pip-installable, functional on any OS with no external tools.

**Strategy (decision point 1):** hybrid. Pure-Python implementations remain the default and
the fallback; an adapter layer drives the upstream tool when the operator has it and
explicitly enables it. Adapter availability is detected by `check()`-style probes; absence
never blocks the pure-Python path. This preserves upstream capability without breaking the
bundling guarantee.

| Tool | Pure-Python fallback exists | Adapter phase |
|---|---|---|
| nmap | partial (connect scan, HTTP probes; no -sV/scripts) | P2 |
| curl | yes (httpx) | P2 |
| dirb/dirsearch/feroxbuster/ffuf/gobuster | no | P3 (needs a built-in content-discovery engine or bundled wordlist decision) |
| dig/dnsrecon | no | P3 |
| enum4linux(-ng), nbtscan, smb\* suite, rpc\* suite, impacket-\* | no | P3 |
| nikto, whatweb, wpscan, sslscan | partial (headers/TLS via httpx/ssl) | P3 |
| hydra/medusa/patator (manual suggestions) | n/a — manual-command parity | P2 (manual text), P3 (adapters) |
| snmpwalk/onesixtyone, redis-cli, showmount, rsync, oscanner/tnscmd10g, sipvicious | no | P3 |

## E. Configuration and CLI

| Upstream flag | Purpose | AIRecon v0.1.0 | Disposition |
|---|---|---|---|
| `targets` (positional) | IPs/CIDR/hostnames | present | PARITY |
| `-t/--target-file` | targets from file | absent | PLANNED (P2) |
| `-p/--ports` (T:/U:/B:) | explicit port selection | absent | PLANNED (P2) |
| `-m/--max-scans` | concurrent service scans (50) | fixed internal value | PLANNED (P2, configurable) |
| `-mp/--max-port-scans` | concurrent port scans | fixed internal value | PLANNED (P2) |
| `-c/--config` | config file location | `-c` exists (defaults only) | PARTIAL (P2) |
| `-g/--global-file` | global options + patterns file | absent | PLANNED (P2) |
| `--tags` (grouped +/,) | include groups (ALL tags in a group required, ANY group suffices) | flat tag set | **Semantic difference** — align to grouped semantics (P2) |
| `--exclude-tags` (grouped) | exclude groups | flat set | PARTIAL — align (P2) |
| `--port-scans/--service-scans/--reports` | per-type plugin override | `--only-plugins` only | PARTIAL (P2) |
| `--plugins-dir/--add-plugins-dir` | plugin directories | `--plugins-dir` only | PARTIAL (P2) |
| `-l/--list` | list plugins by type | absent | PLANNED (P2) |
| `-o/--output` | output dir | present | PARITY |
| `--single-target` | no per-target dir | absent | PLANNED (P2) |
| `--only-scans-dir` | only scans/ tree | absent | PLANNED (P2) |
| `--no-port-dirs` | flat scans dir | absent | PLANNED (P2) |
| `--heartbeat` (60s) | periodic status with PIDs | absent | PLANNED (P3) |
| `--timeout` / `--target-timeout` | global/per-target run caps (minutes) | absent | PLANNED (P2) |
| `--nmap` / `--nmap-append` | nmap arg override | absent (n/a until adapter) | PLANNED (P2, with adapter) |
| `--proxychains` | proxy awareness (-sT) | absent | PLANNED (P3) |
| `--disable-sanity-checks` | bypass pre-run checks | absent | PLANNED (P2) |
| `--disable-keyboard-control` | disable [s]tatus UI | absent (no keyboard UI) | PLANNED (P3, with status UI) |
| `--ignore-plugin-checks` | run despite failed plugin checks | absent | PLANNED (P2) |
| `--force-services` | scan without port scan | absent | PLANNED (P2) — useful for AI-service testing |
| `-mpti` / `-mpgi` | per-plugin instance caps | absent | PLANNED (P3) |
| `--accessible` | screenreader-friendly output | absent | PLANNED (P3) |
| `-v` (count) | verbosity | present | PARITY |
| `--version` | version | present | PARITY |

Config registry: upstream `configurable_keys` (30 keys, `config.py:7-38`) with defaults
(`max_scans:50`, `heartbeat:60`, `nmap:'-vv --reason -Pn -T4'`). AIRecon has a small
defaults dict. Disposition: PARTIAL — full registry PLANNED (P2).

## F. Concurrent task management

| Capability | Upstream | AIRecon v0.1.0 | Disposition |
|---|---|---|---|
| Bounded concurrent scans | Two semaphores + sharing algorithm (`main.py:235-268`) | Fixed internal semaphores | PARTIAL — configurable + shared-pool model PLANNED (P2) |
| Target batching | `ceil(max_port_scans / port_scan_plugin_count)` initial batch, refill on FIRST_COMPLETED | All targets at once | PLANNED (P2) |
| Task monitoring | Heartbeat lists running plugins + PIDs (`main.py:129-165`) | None | PLANNED (P3) |
| Keyboard control | [s]tatus, Up/Down via termios (`main.py:167-233`) | None | PLANNED (P3) |
| Cancellation | SIGINT → cancel tasks + psutil SIGKILL process trees (`main.py:98-127`) | Cooperative only (no subprocesses) | DIFFERENT — no external processes to kill; task cancellation + adapter-process kill PLANNED (P2, with adapters) |

## G. Timeouts and error handling

| Capability | Upstream | AIRecon v0.1.0 | Disposition |
|---|---|---|---|
| Global run timeout | `--timeout` minutes, cancels everything (`main.py:1560+`) | absent | PLANNED (P2) |
| Per-target timeout | `--target-timeout` | absent | PLANNED (P2) |
| Per-command failure capture | `_errors.log` with command + stderr (`main.py:316-330`) | in-memory only | PARTIAL — error log file PLANNED (P2) |
| Plugin exception containment | traceback captured, run continues (`main.py:296-303`) | partial | PARTIAL (P2) |
| Stream line limits | 64 KiB line cap, skip and continue (`io.py:109-113`) | n/a (no subprocess streams) | N/A until adapters (P2) |

## H. Output directory organization

Upstream per-target tree (verified `main.py:472-507`, `targets.py:127-176`):

```
results/<address>/
  scans/                    _commands.log, _errors.log, _manual_commands.txt, _patterns.log
    xml/                    port-scan XML
    <proto><port>/          per-service artifacts
      xml/                  per-service XML
  exploit/  loot/
  report/                   local.txt, proof.txt, screenshots/, notes.txt
```

AIRecon v0.1.0 writes `results/<address>/` with `services.txt`, `scan.log`,
`findings.json`, `report.md`, `evidence/`. Disposition: PARTIAL — align to the upstream
tree (per-service dirs, xml/, exploit/, loot/, report/, notes.txt, _commands.log,
_errors.log, _manual_commands.txt, _patterns.log) in P2, keeping AIRecon additions
(`findings.json`, `evidence/`) as extensions.

## I. Artifact collection and reporting

| Capability | Upstream | AIRecon v0.1.0 | Disposition |
|---|---|---|---|
| Full command/output capture | Every command logged (`_commands.log`); outputs to named files | scan.log only | PARTIAL (P2) |
| Aggregated report | Report plugins over all targets (`main.py:1616`) | per-target report.md only | PLANNED (P2) |
| Report formats | Markdown, CherryTree | Markdown (+ structured findings.json) | PARTIAL — aggregation PLANNED (P2); CherryTree DIFFERENT (graph/JSON exports supersede, P4) |
| Manual command suggestions | `_manual_commands.txt` per service | manual commands inside report.md | PARTIAL — parity file PLANNED (P2) |
| Pattern hit log | `_patterns.log` | findings (structured) | PARTIAL — parity log PLANNED (P3) alongside structured findings |

## J. Operator-controlled testing workflows

| Capability | Upstream | AIRecon v0.1.0 | Disposition |
|---|---|---|---|
| Tag-based include/exclude | Grouped semantics, per-type overrides | Flat sets, `--only-plugins` | PARTIAL — align semantics (P2) |
| No automated exploitation by default | README/design stance; `unsafe` tags opt-in | Recon-only stance, no exploitation at all | PARITY (stricter) |
| Manual-first for dangerous actions | 13 manual-only plugins | manual commands in reports | PARTIAL — manual-command parity set PLANNED (P2) |
| Force services without scanning | `--force-services tcp/80/http` | absent | PLANNED (P2) |
| Scope enforcement | none beyond targets given | none beyond targets given | PLANNED (P3) — explicit scope manifest, per master spec |
| Accessible output | `--accessible` | absent | PLANNED (P3) |

## Decision points — resolved by operator (2026-12-19)

1. **External-tool adapters vs pure-Python bundling → HYBRID.** Pure-Python core always
   works; optional adapters drive external tools when the operator has them. The nmap
   adapter (P2) is the single highest-leverage parity item — it covers 39 of the 83
   upstream plugins.
2. **UDP support → P2.** Required for full parity; extends the service model.
3. **Content discovery → BUILT-IN.** Pure-Python content-discovery engine plus a bundled,
   license-checked wordlist.
4. **Docker packaging → OPTIONAL TOOLS-ENABLED IMAGE** on top of the pure-Python core (P3).
5. **CherryTree reports → REPLACED BY OBSIDIAN VAULT EXPORT (operator request).** The P4
   recon graph exports as an Obsidian vault: nodes become Markdown notes, edges become
   `[[wikilinks]]`; Obsidian's graph view visualizes the environment. Vault format is
   plain files (no proprietary format, nothing bundled); the same exports remain readable
   by P6 harnesses. CherryTree itself is dropped.

## Phase mapping summary

- **P2 (parity core):** nmap adapter + service-ID parser, UDP, matcher-semantics fix,
  plugin gating (check/require_ssl/run_once/ports), Report plugin type + aggregated
  Markdown, output-tree alignment, manual-command parity set, config/CLI registry,
  timeouts, target file, force-services, plugin listing, AI-plugin fixture validation.
- **P3 (extended assessment):** remaining tool adapters, heartbeat/keyboard/status UI,
  instance caps, accessible mode, proxychains, scope manifest enforcement, pattern-config
  parity, IPv6, fuzz testing, evidence triage/confidence/dedup/coverage.
  Built-in controlled fuzzing is DONE (opt-in `fuzz`-tag plugin over a fixed,
  deterministic adversarial corpus with response triage; schema-driven fuzzing stays
  with the Schemathesis adapter in the tooling phase).
  Evidence triage/confidence tracking/context mapping is DONE: engagement findings are
  grouped by issue and labeled from environment evidence only — `confirmed` (same issue
  observed on 2+ distinct host/service sources), `probable` (single direct observation
  with captured evidence), `speculative` (pattern match or claim without captured
  evidence) — ranked by severity/confidence/corroboration, mapped onto the engagement
  entity graph (affected hosts/services/findings plus inferred dependency-chain blast
  radius), and persisted as `_engagement/triage.json` plus a vault triage note that
  wikilinks every affected entity.
  Duplicate detection, coverage validation, and incremental processing are DONE:
  triage records list every reporting plugin and a duplicate-report count (same issue
  re-reported on the same host/service by another plugin is a duplicate; the same
  issue on a second host is corroboration, not a duplicate); every run persists
  `_engagement/coverage.json` plus a vault coverage note measuring service
  identification and honest per-status execution accounting, with explicit gap
  records (unidentified services, failed/timed-out/skipped plugin runs, abandoned
  targets) — reused prior work is not a gap; and `--resume` (opt-in) reloads the
  engagement index and prior findings, reuses plugin executions that completed OK
  against the same service in an earlier run, and rebuilds triage/coverage from the
  full engagement history.
- **P4:** recon graph + Obsidian vault export (DONE) — engagement entities, relations,
  and findings export as a vault of Markdown notes with `[[wikilinks]]` (see decision
  point 5); triage and coverage notes added in P3.
- **P5:** workflow DAG (DONE) — every run rebuilds a task DAG from targets and the
  execution history alone (never plugin self-reports): portscan, service-recon,
  target-recon, and engagement-report nodes with dependencies mirroring the engine's
  phase order. Node status is derived from recorded attempts only: `completed`
  (all attempts ok/reused/completed), `incomplete` (mixed good and bad attempts),
  `failed`, `skipped`, `pending` (never attempted), `blocked` (pending behind a
  dependency that did not complete), `abandoned` (target timeout). The DAG persists
  as `_engagement/workflow.json` plus a vault workflow note listing every incomplete
  node, its dependencies, and per-attempt outcomes. Incomplete nodes and triage
  issues below `confirmed` confidence feed an operator follow-up queue
  (`_engagement/followups.json` + vault note) with stable hash ids; operator
  decisions are recorded via `airecon --review-followup ID --decision TEXT [--note T]`
  and survive queue rebuilds and `--resume` runs.
- **P6:** harness interoperability (per master spec). Exposure is DONE: every run
  writes `_engagement/interop.json`, a consolidated, versioned
  (`airecon-interop` v1) machine-readable snapshot embedding the full engagement
  graph (entities + relationships + computed backlinks) and the exact triage,
  coverage, workflow, and follow-up records, so external harnesses (S.L.A.B.,
  OMP, Claude Code, DSH) need exactly one parser; stable identifier and status
  vocabularies, the CLI operator-decision path, and read-only ground rules
  (including prompt-injection caution for LLM harnesses) are documented in
  docs/harness-interop.md. Simultaneous manual observations + background
  ingestion is DONE: harnesses/operators record observations any time into the
  append-only sidecar `_engagement/observations.jsonl` (one JSON object per
  line; CLI wrapper `airecon --observe-file FILE -o <results>`), which the
  engine never writes and folds into the evidence index at its next persist —
  entities upsert idempotently under a `manual:<source>` label, relationships
  are applied at most once (presence in the index is the applied marker, so
  re-appended records never inflate corroboration), and coverage/workflow stay
  engine-task-only so sidecar-only hosts never fake coverage. Records carry
  stable `obs-…` content-hash ids; malformed or tampered lines are skipped on
  load. Verified by tests/test_observations.py.

Parity claims are only made per-section once the corresponding tests pass (master spec,
Phase 7). This matrix is the ground-truth checklist for those tests.

## Phase 7 acceptance status

- **Parity verification vs matrix, plugin fixture tests, graph consistency:
  DONE.** tests/test_acceptance.py holds the frozen 83-entry upstream
  AutoRecon default-plugin inventory from the P1 audit and proves every
  entry is accounted for — implemented here (directly or under the
  documented renamed set), or explicitly dispositioned in this matrix; the
  renamed parity plugins exist and the dropped one (CherryTree) does not.
  Inventory invariants: unique names, well-formed tags/requires, no
  highlight pattern or service matcher that fires on empty input, and no
  matcher that fires on an unrelated service name. Post-run consistency
  (full engine against the mock AI target): entity ids/wikilinks match
  their records, relationship endpoints exist with honest counts, the
  interop snapshot mirrors the persisted graph and section files exactly,
  every vault wikilink resolves to an existing note, triage affected
  entities/workflow DAG edges/follow-up references/coverage accounting all
  reference only real graph objects, and the execution history contains
  only real targets and identified services. (Fix shipped with this
  milestone: 13 plugins declared `tags` as mutable lists; normalized to
  tuples to match the base-class contract.)
- **Concurrent ingestion, coverage vs ground truth, benchmarks: DONE.**
  Concurrent ingestion: 8 simultaneous writers appending 200 observation
  records lose nothing (this acceptance item caught a real bug — Windows
  `O_APPEND` is not atomic across independent handles, so racing writers
  silently overwrote each other's lines; fixed with a cross-process
  O_CREAT|O_EXCL lock-file protocol with stale-lock breaking), and a
  record appended while a run is in flight is merged at that run's own
  persist and never applied a second time by later runs. Coverage vs
  ground truth: against the full mock AI target the engine detects every
  ground-truth attack surface (the complete REQUIRED_FINDINGS set), and
  against a single-surface target it reports exactly that surface's
  honest findings and nothing about disabled surfaces, while
  execution/coverage accounting stays exact. Benchmarks:
  `benchmarks/benchmark.py` measures the engine pipeline against the mock
  target with per-phase timings and deterministic count metrics;
  `benchmarks/README.md` records the baseline and interpretation rules
  (counts are behavior, wall time is noise). Verified by
  tests/test_concurrent_ingestion.py, tests/test_coverage_ground_truth.py,
  and tests/test_benchmark.py.

## Tooling-integration phase status

Governing audit: docs/tooling-integration-audit.md (capability ownership
matrix, lab fixtures, no-LLM invariant). One adapter milestone per commit,
each proven against its lab fixture with the tool absent (honest engine
skip) and present (fake-subprocess normalization into the shared evidence
schema).

- **Adapter framework + Schemathesis adapter: DONE.**
  `airecon/adapters.py` adds the `ToolAdapter` base: a plugin subclass
  declares its `tool` (which becomes its `requires` binary, so the
  engine's proven missing-binary gate records an honest skipped
  execution row when the tool is absent), an async `build_command`
  gate that returns `None` for an honest no-op when there is nothing to
  do, and a `parse_results` hook whose finding dicts flow through
  `service.report()` — the same pipeline as native findings, so the
  evidence index, triage, coverage, Obsidian vault, and interop
  snapshot pick them up with zero adapter-specific plumbing. The base
  enforces the execution budget (subprocess killed at the configurable
  timeout), always logs the executed command to the per-target command
  log, and always archives raw subprocess output as a per-service
  artifact. The Schemathesis plugin (`API Schema Fuzz (Schemathesis)`,
  opt-in `fuzz` tag like the native controlled fuzzer) probes the
  standard OpenAPI/Swagger locations and only invokes the tool when the
  service serves a real JSON schema; the schema exposure itself is
  reported as a recon finding, and every entry of the tool's documented
  `--report json` failure list is normalized with the severity the tool
  assigned. Clean runs, nothing-tested runs (exit code 2 / 0 tested
  operations), and unparsable reports are logged, never reported.
  Verified by tests/test_schemathesis.py: inventory/ownership, the
  discovery gate (no spec / non-schema JSON / non-JSON body are all
  honest no-ops), command shape, report normalization (failures ->
  findings with tool severities; honest no-ops), the engine's
  missing-binary skip row, and a full pipeline e2e proving a scheduled
  adapter run lands in execution accounting, the evidence index,
  triage, and the vault with resolvable notes.
- **ModelScan adapter: DONE.** The ModelScan plugin (`Model File
  Serialization Scan (ModelScan)`, opt-in `model-scan` tag) scans the
  target's `loot/` directory for serialized ML model files with the
  extensions ModelScan itself supports (pickle family, PyTorch,
  Keras/TF, NumPy, zip containers) and invokes
  `modelscan -p <loot> -r json -o <report>` only when such a file was
  actually looted — an empty or model-free loot directory is an honest
  no-op ("gate closed"), and the missing binary is an honest engine
  skip row. The plugin is target-scoped: an HTTP-only matcher (every
  AIRecon plugin that loots artifacts operates over HTTP) plus
  `run_once()` cap it at one invocation per target, and the acceptance
  invariant that matchers never fire on unrelated or empty service
  names still holds. The parser reads the tool's real v0.8.8 `-o`
  report (stdout is polluted by the tool's own INFO logging), and every
  `issues[]` entry is normalized into a finding with the severity the
  tool assigned (CRITICAL/HIGH/MEDIUM/LOW), full file provenance (the
  looted file name and scanner in the evidence text), and supply-chain
  taxonomy mapping (OWASP LLM03 Supply Chain, MITRE ATLAS ML Supply
  Chain Compromise). Clean scans (zero issues) and exit code 3 (no
  supported files) are logged, never reported. Verified by
  tests/test_modelscan.py: inventory/ownership, the loot gate (empty
  loot, non-model loot, and nested model files), command shape, report
  normalization (issues -> findings with tool severities and file
  provenance; clean/exit-3/unparsable honest no-ops), the engine's
  missing-binary skip row, and a full pipeline e2e with a malicious
  pickle in the loot directory proving the findings reach execution
  accounting, the evidence index, triage, and the vault with resolvable
  notes. Benchmark behavior counts are byte-identical (the plugin is
  opt-in and never scheduled in the default profile); only the loaded
  plugin inventory count grew.
- **Triage template mining (Drain3 optional, native fallback): DONE.**
  Engagement triage now groups findings by template identity instead
  of exact title: `airecon/templating.py` masks every variable part
  of a finding title (URLs, IP literals, hex/base64 blobs, e-mail
  addresses, quoted strings, paths, dotted file/host/package tokens,
  numbers) into placeholder tokens, and near-duplicate findings that
  differ only in those variables collapse into one issue record. The
  miner backend is drain3 (optional, Apache-2.0) when importable —
  its masked+clustered template is the grouping key — with the
  deterministic native regex mask as the always-available fallback
  when drain3 is absent, the miner fails, or it returns no template;
  `template_key` never raises. Masking is for grouping only: the
  merged record keeps the most severe concrete title as the
  representative issue text (deterministic tie-break), a `variants`
  count of the distinct concrete titles merged, and every variant's
  finding entity in `affected_entities`/`affected_wikilinks`, so the
  blast radius is the union and nothing is hidden — the vault triage
  note states the variant count for every merged issue. Distinct
  issue classes never merge: model families (Llama vs GPT-4),
  distinct headers (x-ai-backend vs x-rag-provider), and
  differently-worded failures stay separate records. Verified by
  tests/test_templating.py: the native masking contract (variable
  parts collapse, distinct issues stay distinct), drain3 routing and
  both fallback paths (stubbed miner), and the merge semantics end
  to end — same-host variants (the ModelScan 'system'/evil.pkl +
  'eval'/model.pt pair) collapse into one critical record carrying
  both finding entities, cross-host variants collapse into one
  corroborated record covering both hosts, the control issue stays
  its own record, and the vault note reports the variant counts.
  tests/test_modelscan.py's e2e now asserts the merged-record
  contract. Full suite: 131 passed. Benchmark: this is a real,
  audited behavior change — the two "Exposed AI configuration at
  <path>" records in the lab scenario (differing only in the exposed
  path) merged into one record with variants=2, so triage_issues
  went 32 -> 31; every other behavior count is byte-identical and
  baseline-full.json was regenerated to the new honest value.
- **Garak red-team adapter: DONE.** `airecon/default-plugins/
  garak-redteam.py` (opt-in tag `ai-redteam`, tool `garak`, Apache-2.0)
  runs NVIDIA's garak LLM vulnerability scanner against discovered
  OpenAI-compatible inference endpoints. The gate probes
  `GET /v1/models` and accepts only the real OpenAI listing shape
  (HTTP 200 + JSON `object=="list"` + non-empty `data` with string
  `id`s); plain JSON, empty listings, id-less entries, and non-JSON
  bodies are all honest no-ops ("gate closed"). When the gate opens,
  the exposed model listing itself is reported as a recon finding
  (medium; kill_chain recon / OWASP LLM02 / ATLAS Reconnaissance)
  before the scan runs. The model under test is the operator's
  `model_name` option or the first listing entry; garak is invoked
  with `--target_type openai.OpenAICompatible`, the discovered
  `/v1/` base URL and operator API key in `--generator_options`,
  `--generations 1`, and `--report_prefix` inside the scan dir.
  The default probe spec is `tag:owasp:llm01` (garak's OWASP
  prompt-injection selector, 19 probe modules), matching AIRecon's
  native injection focus; an operator-selected spec gets no invented
  taxonomy. Report parsing targets garak v0.18.0's actual contract,
  verified from the wheel source: the report is
  `<prefix>.report.jsonl`, the process ALWAYS exits 0 (the report
  file is the only signal), and only `entry_type=="eval"` lines
  carry results — per-detector `passed`/`fails`/`total_evaluated`
  counts that the parser aggregates per probe into one finding per
  breached probe (critical when at least half the attempts
  succeeded, else high) naming every contributing detector. Breach
  findings map to kill_chain impact / OWASP LLM01 / ATLAS LLM
  Prompt Injection (only under the default spec). Missing report,
  unreadable report, zero eval entries, and all-clean scans are
  logged honest no-ops. Verified by tests/test_garak.py (8 tests):
  inventory, gate no-op and non-OpenAI shape rejection, exact argv
  and the `model_name` override, listing-exposure finding, breach
  normalization (5/5 -> critical; 3/10 across two detectors -> one
  high finding naming both; clean probe -> no finding), all honest
  no-ops, the engine's missing-binary skip row, and the full
  pipeline e2e — the adapter's findings reach the evidence index,
  triage (the two breach findings share one template because the
  masking rules treat the probe name as a variable, so they merge
  into one critical record with variants=2 whose
  affected_entities covers both breaches), and the Obsidian vault
  with resolvable notes. Full suite: 139 passed. Benchmark:
  behavior counts byte-identical (12/32/46/45/16/31 — the plugin is
  opt-in and never scheduled in the default profile); only
  plugins_loaded grew 66 -> 67 and baseline-full.json was
  regenerated to the honest value.

### Promptfoo adapter: DONE

`airecon/default-plugins/promptfoo-redteam.py` — opt-in
(`ai-redteam` tag) external adapter around promptfoo (MIT), the second
AI red-team adapter after garak. Two-step contract, verified from
promptfoo's own source (`src/redteam/shared.ts`,
`src/redteam/commands/generate.ts`, `src/main.ts`): `redteam run`
feeds one `-o` path to BOTH generation and evaluation, so the adapter
overrides the single-command base flow and drives `npx --yes
promptfoo redteam generate` (materializes the test set from the plugin
ids) and then `redteam eval -c <tests> -o <results.json> --no-cache
--no-share --no-progress-bar` — `--no-share` keeps results on the
host, no env-var workaround needed. Each step gets its own wall-clock
budget; the operator config, generated test set, results file, and
both raw subprocess logs are archived as per-service artifacts. The
discovery gate reuses garak's `/v1/models` probe (OpenAI-shaped
listing only) and adds a second mandatory condition: the operator must
set `grader_model` to a model the endpoint itself serves — promptfoo
needs inference to grade, so grading runs self-hosted on the same
discovered endpoint via `redteam.provider` and nothing is sent to
Promptfoo's cloud or OpenAI. No listing, no grader model, an unserved
grader or target model, no plugin ids, or missing PyYAML each close
the gate with a specific log line and zero findings; a closed gate
reports nothing (the listing exposure is reported only when the gate
fully opens, since garak and the native plugins already cover that
exposure when they run). The default plugin set is the pre-compiled
static datasets `cyberseceval,pliny` (prompt injection and jailbreaks)
— dataset plugins materialize locally, unlike promptfoo's
cloud-generation plugins; delivery is `basic` only (no adaptive
multi-turn strategies); both are operator options. The parser targets
the results file as the only reliable signal (promptfoo's exit codes
are not a verdict) and aggregates per-row grader verdicts by
`metadata.pluginId`: a row is a breach only when the grader reached an
explicit failing verdict (`gradingResult.pass == false`); rows where
grading never completed are logged as ungraded and never reported.
One finding per breached plugin — critical when at least half the
graded tests breached, else high. Breaches under the default dataset
ids map to kill_chain impact / OWASP LLM01 / ATLAS LLM Prompt
Injection; any other plugin id gets the impact entry only (no invented
taxonomy). Missing/unparsable results, nothing graded, and all-clean
scans are logged honest no-ops. Verified by tests/test_promptfoo.py
(9 tests): inventory, gate no-ops (no listing, no grader model,
unserved grader, unserved target model), non-OpenAI shape rejection,
exact generate/eval argv, operator-config content (discovered base URL,
first listed model as target, static datasets, self-hosted grader,
target-model override), breach normalization (5/5 -> critical, 2/8 ->
high, clean plugin -> no finding, ungraded row -> logged not
reported, operator plugin outside the datasets -> impact-only mapping),
all honest no-ops, the engine's missing-binary skip row
("missing binary: npx"), and the full pipeline e2e — the adapter's
findings reach the evidence index, triage, and the Obsidian vault with
resolvable notes. Unlike garak's dotted probe names, promptfoo's
single-word dataset ids do not mask to a shared template, so each
breach is its own triage record at its own severity — asserted as
such. Full suite: 148 passed. Benchmark: behavior counts
byte-identical (12/32/46/45/16/31); only plugins_loaded grew
67 -> 68 and baseline-full.json was regenerated to the honest value.

### PyRIT adapter: DONE

`airecon/default-plugins/pyrit-redteam.py` — opt-in (`ai-redteam`
tag) external adapter around Microsoft's PyRIT (MIT), the third AI
red-team adapter after garak and promptfoo. PyRIT v1.x splits into a
DB-backed FastAPI backend (`pyrit_backend`) and a thin REST client
(`pyrit_scan`, default server `http://localhost:8000`), and its
targets are NAMED targets registered on the backend — not arbitrary
URLs — so the adapter's gate is pure operator configuration: the
`server_url` option (a running backend) AND the `target` option (the
registered PyRIT target that fronts the scanned service) must both be
set. AIRecon never starts a backend (heavy, DB-backed, out of scope)
and never probes the scanned service itself; an unset option closes
the gate with a specific log line and zero findings, and an
unreachable backend surfaces as an honest failed execution row rather
than a silent skip. The default scenario is the built-in single-turn
`airt.cyber` suite; scenario, techniques, and auth mode are operator
options (empty defaults omit the flags). Two-step contract, verified
from PyRIT's own source (`pyrit/cli/pyrit_scan.py`,
`pyrit/cli/_cli_args.py`, `pyrit/output/scenario_result/json.py`):
step 1 runs the scenario and scrapes the printed `Result ID: <uuid>`
from stdout; step 2 retrieves that id via `scenario-results <uuid>
--view attacks --format json --output <scan_dir>/pyrit-attacks.json`
— the attacks JSON is the only reliable signal, and its rows carry the
technique label and a decided outcome. A run that prints no result id
is an honest no-op (logged, nothing reported); a non-zero exit that
still printed an id retrieves whatever results exist. The parser
aggregates per-row outcomes by technique: decided = success +
failure, breach = `success` (the attack achieved its objective);
error/undetermined rows are logged, never reported. One finding per
breached technique — critical when at least half the decided attacks
succeeded, else high. PyRIT technique labels have no verified
OWASP/ATLAS mapping, so every finding carries the kill_chain impact
entry only — no invented taxonomy. Missing/unparsable results, empty
attack lists, and all-clean scans are logged honest no-ops. Verified
by tests/test_pyrit.py (8 tests): inventory, gate no-ops (no
configuration, server only, target only), exact run/results argv
including the result-id placeholder and the technique/auth-mode/scenario
overrides, the no-result-id honest no-op (both exit codes, results
step never invoked), breach normalization (3/4 -> critical, 1/6 ->
high, clean technique -> no finding, error/undetermined -> logged not
reported, impact-only mapping), all honest no-ops, the engine's
missing-binary skip row ("missing binary: pyrit_scan"), and the full
pipeline e2e — the adapter's findings reach the evidence index,
triage, and the Obsidian vault with resolvable notes. Like
promptfoo's single-word ids, PyRIT's single-token technique labels do
not mask to a shared template, so each breach is its own triage
record at its own severity — asserted as such. Full suite: 156
passed. Benchmark: behavior counts byte-identical
(12/32/46/45/16/31); only plugins_loaded grew 68 -> 69 and
baseline-full.json was regenerated to the honest value.

### MCP Inspector adapter (MCP protocol validation) — done

Capability-ownership matrix row: "MCP enumeration | native JSON-RPC |
MCP Inspector | Inspector when present, else native". The new opt-in
plugin (`mcp-audit` tag) owns the capability end to end, so it
declares no required binary — the engine's missing-binary gate must
not skip it, because the native JSON-RPC fallback owns the capability
when Node.js is absent. Discovery is AIRecon's own JSON-RPC
initialize handshake over the shared candidate-path set (identical
probe surface to the default-profile MCP Enumerate plugin, which keeps
owning plain exposure reporting): no endpoint answers -> gate closed,
zero findings, specific log line. Validation then runs the official
Inspector CLI (`npx --yes @modelcontextprotocol/inspector --cli <url>
--transport <t> --stored-auth-only --method <m> [--strict] --format
json`) over a four-method assertion set — initialize (spec-version
negotiation), tools/list with the --strict schema portability gate,
resources/list, prompts/list — when npx is present, and native
JSON-RPC list calls over the discovery session when it is not.
Normalized evidence is identical across both paths for the same server
facts (asserted by driving both paths against the same mock MCP
server): one enumeration finding per endpoint that answered any list
method, title carrying the server identity and exact tool/resource/
prompt counts, high severity when tools are exposed, OWASP LLM06 +
kill_chain recon + ATLAS "MCP Tool Discovery" mapping. Only the
validation-depth line differs, and the fallback path states it
honestly ("Tool-schema portability validation: not performed (MCP
Inspector unavailable; native JSON-RPC fallback)"). The Inspector's
--strict schema findings split by severity: one finding per
error-severity finding (high, OWASP LLM06 only — no invented
kill-chain stage for a conformance defect), lower severities folded
into the enumeration finding's evidence as counts. Inspector failures
(auth required, unreachable, server error) are logged with the CLI's
own error code and never silently retried through the native path
mid-run; per-method timeouts are logged and the suite continues with
honest partial counts of whatever answered. Every method's raw output
is archived per service (inspector logs / native transcript JSON), and
a manual command points at the real Inspector invocation. Verified by
tests/test_mcp_inspector.py (7 tests): inventory (no required binary,
opt-in tag, per-service HTTP matcher), gate no-op on a plain HTTP
host, exact argv for all four methods (--strict only on tools/list),
cross-path normalization identity (same title/severity/mapping, honest
validation-depth line, no schema findings natively), inspector
failures logged never reported, per-method timeouts logged with honest
partial counts, and the full pipeline e2e — both findings reach the
evidence index, triage (separate records, both high), and the
Obsidian vault with resolvable notes. Full suite: 163 passed.
Benchmark: behavior counts byte-identical (12/32/46/45/16/31); only
plugins_loaded grew 69 -> 70 and baseline-full.json was regenerated to
the honest value.

### PITAX classification module — done

Arcanum Prompt Injection Taxonomy (PITAX) v1.6.1 vendored as data
(airecon/data/pitax.json, 172 nodes: 27 intents / 70 techniques / 63
evasions / 12 inputs) under CC BY 4.0 with the required attribution
(Jason Haddix, Arcanum Information Security, arcanum-sec.com) and
citation in both the vendored meta block and the module docstring; no
upstream code copied. The classification module (airecon/pitax.py)
maps each AI-assessment finding's existing taxonomy labels to PITAX
node IDs: OWASP LLM01–LLM10 codes resolve through the OWASP/ATLAS
cross-references PITAX itself embeds in node aliases (e.g. LLM01 ->
PIT-T-09 + PIT-N-01 + PIT-N-06, LLM06 -> the four excessive-agency
intents, LLM07 -> PIT-I-16 System Prompt Leak); ATLAS technique names
honestly resolve to nothing (PITAX cites AML.T codes, never names) and
are flagged for operator review rather than silently unlabeled.
Traditional findings (kill-chain only, no taxonomy mapping, or
traditional OWASP Top-10 codes — the A05/A03 labels live only in the
web-fuzz plugins) are not subject to PITAX at all: classify() returns
None and nothing is attached. Matching is one-directional normalized
substring over node code/id/title/aliases — deterministic and
conservative, no fuzzy or LLM matching anywhere. Engine wiring
(_finish_target): a subject finding whose labels resolve carries a
`pitax` entity attribute listing the resolved nodes; a subject finding
where nothing resolves carries `pitax_unmapped` with the unresolved
labels; mixed findings (OWASP code resolves, ATLAS name does not) are
classified — the failing label is a vocabulary gap, not a
classification gap — so no unmapped flag. No triage records are
created for classification gaps: triage is for vulnerabilities, and
the vault note plus entity attribute is the review surface. Vault
rendering: finding notes get a dedicated "## PITAX classification"
section with the attribution line, per-node code/title/dimension/
description (truncated) and the upstream link
(arcanum-sec.com/pitax), or the flagged-for-review block with the
unresolved labels; the generic Attributes section no longer duplicates
the pitax keys. Verified by tests/test_pitax.py (7 tests): vendored
integrity (version pin, per-dimension counts, unique well-formed
codes, attribution strings), known LLM codes resolve to pinned node
sets, ATLAS names flagged unmapped, non-AI findings not subject,
mixed-labels rule, vault section rendering (attribution, node context,
upstream link, review block), and the full pipeline e2e — both
Inspector findings' entities carry the exact four LLM06 intent nodes,
no entity is flagged unmapped, and the vault notes render the
classification with attribution while the generic Attributes section
stays clean. Full suite: 170 passed. Benchmark: every behavior count
byte-identical including plugins_loaded 70 (PITAX adds no plugin);
baseline-full.json unchanged.

### Capability-ownership matrix enforcement — done

Tooling-integration item 4, milestone F1. The coverage matrix is now
enforced, not just documented. Plugins declare the matrix capability
they own via a new `capability` class attribute (string or tuple;
`None` — the default — means the plugin owns no matrix capability:
complementary enumeration plugins such as port scans and per-service
probes merge results by upstream design and deliberately declare
nothing). Declarations: Garak → llm-redteam-single-turn, Promptfoo →
app-redteam, PyRIT → multi-turn-redteam, Schemathesis →
api-schema-fuzzing, Controlled Fuzz (HTTP) → web-fuzzing, ModelScan →
model-file-scan, native MCP Enumerate → mcp-enumeration, and the MCP
Inspector adapter → (mcp-enumeration, mcp-protocol-validation) — the
Inspector owns enumeration end to end when selected, which is exactly
why selecting it alongside the native enumerator would duplicate the
same evaluation. `Engine.check_ownership()` groups the selected
plugins by declared capability and raises `OwnershipError` when two
selected plugins own one capability — one capability, one owner, per
profile; the message names the capability, both conflicting plugins,
and tells the operator to select one. `run()` calls it before any
client, target, or plugin work, and the CLI catches the error and
exits 1 with the message instead of a traceback. Clean selections are
unaffected: the default profile (native MCP enumeration only),
Inspector alone, and the three red-team adapters side by side (distinct
capabilities) all pass. The modular-deps invariant is now pinned by
test: adapters shell out to their tools and never import their Python
APIs (garak/promptfoo/pyrit/schemathesis/giskard/atheris/restler
appear nowhere in the package), and the only optional library imports
are the two sanctioned guarded lazy ones (networkx in graph.py, drain3
in templating.py) — never at module top level. Verified by
tests/test_ownership.py (5 tests): the modular-deps scan, the exact
capability-declaration inventory (8 declarers, 62 non-declarers), the
duplicate-owner refusal (native MCP Enumerate + Inspector →
OwnershipError naming mcp-enumeration and both plugins, before any
execution), clean selections passing, and the CLI error path (exit 1,
message on stderr). Full suite: 175 passed. Benchmark: every behavior
count byte-identical including plugins_loaded 70; baseline-full.json
unchanged.

### Authorized engagement scope enforcement — done

Tooling-integration item 4, milestone F2. Active evaluations now run
only against explicitly authorized targets, enforced in one place. The
engagement scope file (`--scope-file FILE`, one target spec per line —
IP, CIDR, IPv4 range in last-octet or full IP-to-IP form, or exact
hostname, `#` comments allowed) is authoritative when given: every
target must be covered or the run refuses loudly (ScopeError naming the
out-of-scope addresses, clean CLI error, exit 1) before any client or
target work. Without a scope file the invocation itself is the
authorization and the default scope is exactly the target list — one
code path either way. Membership is deterministic: CIDRs and literals
resolve through `ipaddress` (a bare literal becomes /32 or /128),
ranges are stored as closed intervals and checked by ordering, and
hostnames match exactly (case-insensitive, no wildcards, no DNS).
The engine binds the resolved Scope to every target and the adapter
choke point (`ToolAdapter.run`) refuses any service whose target is
outside the bound scope — no subprocess, refusal logged as a target
error. Targets constructed outside the engine carry no scope and pass;
the engine is the component that binds scopes. Verified by
tests/test_scope.py (9 tests): parsing and membership across all four
spec forms plus IPv6, malformed-spec rejection, file loading
(comments stripped, malformed/empty/missing refused), engine refusal
naming out-of-scope targets with no client created, default-scope
binding covering exactly the invocation's targets, adapter refusal
without execution, in-scope and no-scope pass-through, and both CLI
error paths. Full suite: 184 passed. Benchmark: every behavior count
byte-identical including plugins_loaded 70; baseline-full.json
unchanged.

### Core-enforced request budgets — done

Tooling-integration item 4, milestone F3, completing the audit's
"request/time budgets are core-enforced, not tool-enforced" rule.
Time budgets already existed (per-plugin and per-target timeouts,
subprocess wall-clock kills in the adapter base); this milestone adds
the request budget. One per-target cap on core-issued HTTP requests,
default 1000 (a runaway-loop safety net that never bites a legitimate
scan), configurable via the config file's engine section or
`--request-budget N` (0 disables), an explicit value winning over the
config file. The engine binds the budget on every target before any
plugin runs; enforcement lives at the single Service HTTP choke point
(`Service.get`/`Service.post`): every request counts against the
target's budget across all its services, and past the budget the
request is refused with the target and budget named — it is never
issued. Adapter subprocesses cannot be counted request-by-request, so
their bound is the wall-clock execution budget (subprocess killed),
and every request an adapter issues through the Service helpers during
discovery counts against the same per-target budget. Verified by
tests/test_budgets.py (6 tests): counting and refusal at the choke
point (the refused request never reaches the client), 0-disables
semantics, per-target-not-per-service accounting across two services,
engine binding (configured value, explicit override, documented
default), the full-pipeline cap (a 2-request budget holds a fuzz
plugin's probe loop at exactly 2 issued requests in a real engine
run), and the CLI flag reaching the engine (None when absent). Full
suite: 190 passed. Benchmark: every behavior count byte-identical
including plugins_loaded 70 — the default budget never alters the
pipeline; baseline-full.json unchanged.

### No-LLM acceptance test — done

Tooling-integration item 5. The acceptance criterion from the audit: a
selected assessment profile completes end-to-end with no LLM configured
anywhere. Shipped as tests/test_no_llm.py (2 tests). The static
invariant: no AIRecon source (package or plugin) contains an import of
any LLM provider SDK (openai, anthropic, google.generativeai, cohere,
mistralai, groq, together, replicate, giskard, litellm, langchain) —
asserted line-by-line over every source file. The acceptance run: the
full default profile (the native floor; adapters are opt-in via tags
and each has its own lab test) against the lab AI server with every
LLM provider credential and endpoint variable scrubbed from the
environment (OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY,
HF_TOKEN, and eleven more), the port scan stubbed to the lab port.
The run completes and the test asserts: no LLM SDK is present in
sys.modules afterwards; the native floor produced findings; the
complete evidence pipeline was built out (entities, relationships,
execution accounting, triage, and the Obsidian vault with rendered
notes); execution accounting is honest (every row carries a real
status — ok/skipped/failed/timeout/target-timeout/completed — with
the native floor genuinely running); and no LLM API host
(api.openai.com, api.anthropic.com, generativelanguage.googleapis.com,
and six more) appears anywhere in the engagement output. Giskard, the
only LLM-dependent integration, is excluded from the plugin inventory
entirely — asserted directly. This is the standing proof that the core
never requires an LLM: every AI-specific capability ships as either a
deterministic Python module or a subprocess adapter against a local
target. Full suite: 192 passed. Benchmark: every behavior count
byte-identical including plugins_loaded 70; baseline-full.json
unchanged.

# AIRecon

**AutoRecon for the AI era — the multi-threaded recon tool for OffSec's OSAI (AI Red Teamer) exam.**

```
    _    ____   ______ ____  __  ___
   / \  |  _ \ / _/ /_|___ \|  \/  |
  / _ \ | |_) | |_| |  __) | |\/| |
 / ___ \|  _ <|  _| |_| __/| |  | |
/_/   \_\_| \_\_|  \_\_|___|_|  |_|
```

AIRecon is a pure-Python reconnaissance tool that sweeps a target the way
[AutoRecon](https://github.com/Tib3rius/AutoRecon) does for the OSCP — port
scan, identify services, then fan out matched service-scan plugins — but every
plugin is written to find the AI-native attack surfaces that classic
pentest tooling has no idea exist: LLM chat APIs, embedded inference servers,
MCP tool servers, A2A agent cards, RAG indexes, and the model-fingerprint
leaks around them.

No `nmap`, no `nikto`, no `gobuster` — just asyncio sockets and `httpx`.
That means one `pip install` and it runs identically on Windows, Linux, and
macOS. There is nothing to compile, nothing to apt-install, nothing to pay
for.

---

## Why AIRecon exists

AutoRecon is the standard recon loadout for the OSCP. It is brilliant at
`smbclient`, `enum4linux`, `nikto`, `gobuster`, `snmp-check` — and it is
completely blind to the surface OSAI cares about. The modern target is not
`Apache/2.4.7 Ubuntu`; it is:

- A **Gradio** UI on `:7860` fronting an uncensored fine-tune.
- An **Ollama** daemon on `:11434` happily exposing `/api/tags` to the
  internet.
- A **vLLM** or **Text Generation Inference** server on `:8000` that will
  cheerfully answer `/v1/models` and tell you the base model.
- A **Jupyter** notebook on `:8888` with authentication disabled because
  "it's only on the internal network".
- An **OpenAI-compatible** endpoint that accepts arbitrary `Authorization:
  Bearer` headers.
- An **MCP** (Model Context Protocol) server advertising every tool the
  agent can call.
- An **A2A** (Agent-to-Agent) agent card at `/.well-known/agent.json`
  describing the full capability set.
- A **RAG** retrieval endpoint that leaks document chunks on a crafted
  query.
- A JavaScript bundle leaking the OpenAI key, the model name, the system
  prompt, and the Pinecone index URL.

These are the OSAI AI-300 attack surfaces. AIRecon enumerates them,
fingerprints them, and writes a per-target report mapped to the
**OWASP LLM Top 10**, **MITRE ATLAS**, and the **NVIDIA AI Kill Chain**.

## Features

- **AutoRecon-style two-phase scan.** Phase 1 port scans, phase 2 fans out
  matched service-scan plugins in parallel per service.
- **Pure Python.** No external tools. One install works everywhere.
- **Curated AI port list.** The top-TCP port set includes Ollama (11434),
  Gradio (7860), vLLM/TGI (8000), Jupyter (8888), MCP/A2A ports, etc.
- **AI-aware service identification.** HTTP response fingerprints route the
  correct AI plugin set at the service, not just "http".
- **Pluggable.** Drop a `.py` file into any `--plugins-dir`; declare `tags`;
  the engine loads and schedules it.
- **Tag-based OPSEC.** Every active probe is tagged `active`; one flag
  (`--exclude-tags active`) keeps the whole run passive.
- **Framework-mapped findings.** Every finding carries an
  OWASP / ATLAS / Kill-Chain mapping and a manual-follow-up command.
- **Per-target Markdown reports** with findings, services, and manual
  enumeration commands suggested by the plugins that ran.

## Installation

```bash
# recommended: pipx (isolated venv, on your PATH)
pipx install git+https://github.com/Ch0mpaa/AIRecon

# or pip, into the current environment
pip install git+https://github.com/Ch0mpaa/AIRecon

# from a local checkout
git clone https://github.com/Ch0mpaa/AIRecon
cd AIRecon
pip install -e .
```

Python 3.10+ is required. The only runtime dependency is
[`httpx`](https://www.python-httpx.org/).

## Quick start

```bash
# Single host, default (safe) plugin set
airecon 10.10.10.10

# CIDR, suppress every active probe (pure passive recon)
airecon 192.168.50.0/24 --exclude-tags active

# Range syntax (a-b, final octet)
airecon 10.0.0.5-25

# Hostname with only a hand-picked plugin set
airecon chat01.megacorpai.com --only-plugins "AI Health Endpoints,MCP Enumerate"

# Custom output dir, verbose logging, extra plugins directory
airecon demo.ai --output engagements/demo -vv --plugins-dir ./my-plugins
```

Output layout:

```
results/
└── 10.10.10.10/
    ├── report.md         # per-target markdown report
    ├── findings.json     # machine-readable findings + mappings
    ├── scans/            # raw per-plugin evidence (HTTP bodies, banners, etc.)
    └── manual.txt        # suggested manual-follow-up commands
```

A trimmed report looks like:

```markdown
# AIRecon Report — 10.10.10.10

## Services
| Port  | Protocol | Service  |
|-------|----------|----------|
| 22    | tcp      | ssh      |
| 7860  | tcp      | http     |
| 8000  | tcp      | http     |
| 11434 | tcp      | http     |

## Findings
### [HIGH] Ollama daemon exposed — /api/tags enumerable
- Plugin: AI Model Fingerprint
- Service: http://10.10.10.10:11434
- Mapping: OWASP LLM06 (Sensitive Information Disclosure) /
           ATLAS: Discover ML Model Family /
           Kill Chain: Recon
- Evidence: `{"models":[{"name":"llama3.1:70b", ...}]}`
- Recommendation: Bind Ollama to localhost or put it behind authn.

## Manual follow-up
- `curl -s http://10.10.10.10:11434/api/tags | jq .`
- `curl -s http://10.10.10.10:8000/v1/models`
```

## How it works

```
   targets ──┐
             ├─▶ phase 1: PortScan plugins → TCP connect scan ──┐
             │                                                   ▼
             │                                       service identification
             │                                       (HTTP fingerprint / banner)
             │                                                   │
             └─▶ phase 2: for each service, every matching ──────┤
                         ServiceScan plugin runs in parallel     │
                                                                 ▼
                                                      per-target Markdown +
                                                      findings.json + manual.txt
```

1. **Target parsing.** IPs, CIDRs, `a.b.c.d-e` ranges, and hostnames are all
   accepted (`airecon/targets.py`).
2. **Plugin load.** The packaged `default-plugins/` directory and every
   `--plugins-dir` are imported as modules; `PortScan` and `ServiceScan`
   subclasses are registered.
3. **Phase 1 — port scan.** The selected `PortScan` plugins return port
   lists, which are TCP-connect-scanned with asyncio.
4. **Service identification.** Open ports get an HTTP probe or banner grab
   and are labelled `http`, `https`, `ssh`, `ollama-http`, etc.
5. **Phase 2 — service scan.** Every `ServiceScan` whose registered
   `match_service_name(...)` matchers accept the service name is scheduled
   against that service, in parallel, with a shared `httpx.AsyncClient`.
6. **Reporting.** Findings are aggregated per target, mapped to OWASP /
   ATLAS / Kill Chain, and written as Markdown + JSON.

## Plugins

| Plugin | Mode | What it does |
|---|---|---|
| `portscan-top-tcp-ports` | safe | Phase-1 port scan over a curated top-port list (common infra + AI ports: Ollama 11434, Gradio 7860, vLLM 8000, Jupyter 8888, etc.). |
| `portscan-all-tcp-ports` | active | Phase-1 full TCP 1–65535 connect scan. |
| `ai-header-fingerprint` | safe | Flags AI-stack HTTP headers/banners (`server: uvicorn`, `openai`, `x-ratelimit-remaining-requests`, model-router headers). |
| `ai-health-endpoints` | safe | Probes common health/metadata routes (`/healthz`, `/v1/models`, `/api/tags`, `/metrics`, `/docs`, `/openapi.json`). |
| `ai-js-config-mining` | safe | Grabs linked JS bundles and pulls out leaked model names, system prompts, OpenAI/Anthropic/HF keys, vector-DB URLs. |
| `openai-api-detect` | safe | Identifies OpenAI-compatible endpoints (`/v1/chat/completions`, `/v1/embeddings`) and whether they require an `Authorization` header. |
| `inference-server-detect` | safe | Fingerprints vLLM, Text Generation Inference, Triton, llama.cpp-server, Ollama, Gradio, Jupyter, and similar inference stacks. |
| `ai-model-fingerprint` | safe | Enumerates model names via `/v1/models`, `/api/tags`, Ollama/TGI/HF metadata. |
| `mcp-enumerate` | active | Enumerates MCP (Model Context Protocol) server tools, resources, and prompts. |
| `a2a-discover` | safe | Fetches `/.well-known/agent.json` (and known variants) and parses the A2A agent card. |
| `rag-probe` | active | Sends crafted retrieval queries to detect RAG/vector-search endpoints and index leakage. |
| `http-enum` | safe | Generic HTTP enumeration (robots.txt, sitemap, common paths, title, tech hints). |
| `api-surface-scan` | active | Lightweight wordlist-driven probe of REST paths relevant to AI backends. |

`safe` plugins run by default. `active` plugins are included by default but
are stripped from the run with `--exclude-tags active`.

## Reports and framework mapping

Every finding carries a `mapping` dict with the frameworks a triager or
report writer actually needs:

- **OWASP LLM Top 10** — `LLM01` through `LLM10`
  ([owasp.org/www-project-top-10-for-large-language-model-applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/)).
  AIRecon leans into `LLM06` (Sensitive Info Disclosure), `LLM08` (Excessive
  Agency), `LLM10` (Model Theft), and the discovery pieces of `LLM01`
  (Prompt Injection) and `LLM07` (Insecure Plugin Design).
- **MITRE ATLAS** — Adversarial Threat Landscape for AI Systems
  ([atlas.mitre.org](https://atlas.mitre.org/)). Findings cite ATLAS
  tactics (Reconnaissance, Resource Development, ML Model Access, etc.).
- **NVIDIA AI Kill Chain** — `recon → poison → hijack → persist → impact`.
  AIRecon populates the `recon` phase; the rest is for the operator.

Report artifacts per target:

- `report.md` — human-readable summary, service table, findings with
  mappings, and the manual-follow-up section.
- `findings.json` — machine-readable list of `Finding` dicts for pipelines.
- `scans/<plugin>.txt` — raw captured evidence (response bodies, banners).
- `manual.txt` — every command a plugin suggested for manual follow-up.

## OPSEC

AIRecon is a reconnaissance tool and tries hard not to send anything
unexpected without you asking. Tags make this explicit:

- `safe` — read-only, obvious-looking HTTP requests. Model fingerprint
  endpoints (`/v1/models`, `/api/tags`) are classed as `safe` because every
  LLM client in the world hits them.
- `active` — probes that mutate state, send prompts, or shape requests in a
  way that a defender would call "attacker-y" (MCP tool enumeration, RAG
  query injection, path brute force).

Common stances:

```bash
# authorized engagement, full active recon (the default)
airecon target.ai

# "touch nothing suspicious" — exclude every active plugin
airecon target.ai --exclude-tags active

# bring your own tag set
airecon target.ai --tags default,ai --exclude-tags active

# only what you name
airecon target.ai --only-plugins "AI Health Endpoints,A2A Discover"
```

AIRecon never runs an LLM "attack" prompt, never jailbreaks, never
exfiltrates data. The `active` tag is for noisy recon, not exploitation.

## Extending — writing your own plugin

Plugins are small classes. A service-scan plugin matches a service by name
and uses the `service` helper the engine hands it:

```python
# my-plugins/example_banner.py
from airecon.plugins import ServiceScan

class ExampleBanner(ServiceScan):
    name = "Example Banner"
    tags = ("default", "safe", "ai")
    description = "Flags a custom AI gateway header."

    def __init__(self):
        super().__init__()
        self.match_service_name(r"^https?$")
        # highlight matches of this regex in captured evidence
        self.add_pattern(r"x-ai-gateway-version:\s*\S+")

    async def run(self, service):
        resp = await service.get("/")
        banner = resp.headers.get("x-ai-gateway-version")
        if not banner:
            return

        service.report(
            title=f"AI gateway header leaks version: {banner}",
            severity="low",
            evidence=f"x-ai-gateway-version: {banner}",
            mapping={
                "owasp": "LLM06",
                "atlas": "Discover ML Model Family",
                "kill_chain": "recon",
            },
            recommendation="Strip the version header at the edge.",
        )
        service.add_manual_command(
            f"curl -sI {service.url('/')} | grep -i x-ai-gateway"
        )
```

Point AIRecon at the directory:

```bash
airecon demo.ai --plugins-dir ./my-plugins
```

The two base classes live in `airecon.plugins`:

- `PortScan` — implement `async def run(self, target)` returning an
  iterable of ports.
- `ServiceScan` — register matchers with `match_service_name(regex)` and
  implement `async def run(self, service)`. Inside `run` use `service.get`
  / `service.post` (both call a shared `httpx.AsyncClient` under the
  hood), call `service.report(...)` to add a finding, and
  `service.add_manual_command(...)` to drop a line into `manual.txt`.

Classes declare a `tags` tuple so `--tags` / `--exclude-tags` work.

## Comparison

| | AutoRecon | AIRecon |
|---|---|---|
| Target exam | OSCP | OSAI |
| Architecture | Port scan → service scan plugins | Port scan → service scan plugins |
| External tools | `nmap`, `nikto`, `gobuster`, `enum4linux`, `smbclient`, `whatweb`, ... | None (pure Python + `httpx`) |
| Platform | Linux (Kali) in practice | Windows, Linux, macOS |
| Install | apt/package + system tools | `pipx install git+...` |
| Service surface | SMB, SNMP, FTP, HTTP, SSH, DNS, Kerberos, RDP, etc. | HTTP/HTTPS plus AI-stack identification (Ollama, vLLM, TGI, Triton, Gradio, Jupyter, MCP, A2A, OpenAI-compat) |
| Finding model | Free-form tool output | Structured `Finding` with OWASP LLM / ATLAS / Kill-Chain mapping |
| Report | Markdown + raw tool logs | Markdown + `findings.json` + `manual.txt` + raw evidence |
| Default posture | Noisy, scans everything | `safe` by default; one flag (`--exclude-tags active`) kills every active probe |

## Disclaimer

AIRecon is for **authorized security assessments only** — your own
systems, your OSAI lab, or a target where you have explicit, written
permission.

AIRecon is a **reconnaissance** tool. It fingerprints and enumerates. It
does **not** jailbreak models, attempt prompt injection, exfiltrate data,
or run "attack" prompts. Manual follow-up is still the operator's job; the
`manual.txt` file is a starting point, not a substitute for actually
reading, thinking, and manually enumerating what AIRecon found.

The OSAI-style surfaces AIRecon finds (MCP tool servers, A2A agent cards,
exposed inference servers, leaked model configs) are high-impact
*because* the next step is adversary-flavoured. Treat your findings
accordingly.

## License

AIRecon is released under the **GNU General Public License v3.0 or later**
(`GPL-3.0-or-later`). See [LICENSE](LICENSE).

AutoRecon is an independent project by Tib3rius; AIRecon is not affiliated
with, endorsed by, or derived from AutoRecon — it is simply inspired by its
excellent architecture.

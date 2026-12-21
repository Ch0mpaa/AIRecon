# AIRecon Report — 127.0.0.1

*Generated 2026-12-21 00:03:16 by airecon 0.1.0*

## Summary

| | |
|---|---|
| Target | `127.0.0.1` |
| Services identified | 1 |
| Findings | 9 (critical: 0, high: 0, medium: 3, low: 5, info: 1) |

## Identified services

| Port | Service | URL |
|---|---|---|
| 11434/tcp | http | `http://127.0.0.1:11434/` |

## Findings

| # | Severity | Finding | Service | Framework mapping |
|---|---|---|---|---|
| 1 | **MEDIUM** | Ollama inference server exposed (1 models) | `127.0.0.1:11434` | Kill chain: Recon; LLM10: Unbounded Consumption; MITRE ATLAS: Exfiltration via ML Inference API |
| 2 | **MEDIUM** | OpenAI-compatible inference server exposed (1 models) | `127.0.0.1:11434` | Kill chain: Recon; LLM10: Unbounded Consumption; MITRE ATLAS: Exfiltration via ML Inference API |
| 3 | **MEDIUM** | AI endpoint surface: 5 live paths (3 with AI-config-like JSON) | `127.0.0.1:11434` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 4 | **LOW** | Exposed AI configuration at /api/version | `127.0.0.1:11434` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Discover ML Model Family |
| 5 | **LOW** | Pattern match: LLM model identifier | `127.0.0.1` | Kill chain: Recon |
| 6 | **LOW** | Pattern match: LLM model identifier | `127.0.0.1` | Kill chain: Recon |
| 7 | **LOW** | Pattern match: LLM model identifier | `127.0.0.1` | Kill chain: Recon |
| 8 | **LOW** | Pattern match: AI framework identifier | `127.0.0.1` | Kill chain: Recon |
| 9 | **INFO** | Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) | `127.0.0.1:11434` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |

## Finding details

### 1. Ollama inference server exposed (1 models) — MEDIUM

*Plugin:* `Inference Server Detect` *Service:* `127.0.0.1:11434`
*Framework mapping:* Kill chain: Recon, LLM10: Unbounded Consumption, MITRE ATLAS: Exfiltration via ML Inference API

Evidence:

```
GET /api/tags -> 200, 1 models
version=0.40.25
Models:
  - qwen2.5:0.5b
```

**Recommendation:** Bind Ollama to a trusted interface only and gate /api/tags, /api/pull, and /api/generate behind authentication; expose the service via an authenticated reverse proxy.


### 2. OpenAI-compatible inference server exposed (1 models) — MEDIUM

*Plugin:* `Inference Server Detect` *Service:* `127.0.0.1:11434`
*Framework mapping:* Kill chain: Recon, LLM10: Unbounded Consumption, MITRE ATLAS: Exfiltration via ML Inference API

Evidence:

```
GET /v1/models -> 200, 1 models
fingerprint=OpenAI-compatible inference server
Models:
  - qwen2.5:0.5b
```

**Recommendation:** Require authentication on /v1/models and completion endpoints; set per-tenant quotas and never expose a bare inference server to untrusted networks.


### 3. AI endpoint surface: 5 live paths (3 with AI-config-like JSON) — MEDIUM

*Plugin:* `API Surface Scan` *Service:* `127.0.0.1:11434`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:11434/  (wordlist: ai-endpoints.txt)
probed=61  live=5

  200  /api/status  (application/json; charset=utf-8)  [json]
  200  /v1/models  (application/json)  [AI-config-like JSON]
  200  /api/tags  (application/json; charset=utf-8)  [AI-config-like JSON]
  200  /api/version  (application/json; charset=utf-8)  [json]
  200  /api/ps  (application/json; charset=utf-8)  [AI-config-like JSON]
```

**Recommendation:** Review each live endpoint. Require authentication on health, metrics, debug and config paths; redact model/provider/key names from JSON responses.


### 4. Exposed AI configuration at /api/version — LOW

*Plugin:* `AI Health Endpoints` *Service:* `127.0.0.1:11434`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Discover ML Model Family

Evidence:

```
GET /api/version -> 200
  version = 0.40.25
```

**Recommendation:** Restrict access to health/config endpoints and redact model, backend, and provider identifiers.


### 5. Pattern match: LLM model identifier — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
qwen2.5
```

**Recommendation:** Manually review the captured evidence for context.


### 6. Pattern match: LLM model identifier — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
qwen2
```

**Recommendation:** Manually review the captured evidence for context.


### 7. Pattern match: LLM model identifier — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
llamacpp
```

**Recommendation:** Manually review the captured evidence for context.


### 8. Pattern match: AI framework identifier — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
Ollama
```

**Recommendation:** Manually review the captured evidence for context.


### 9. Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) — INFO

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:11434`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:11434/
missing: Content-Security-Policy  (No CSP header -- XSS/injection mitigations not declared.)
missing: X-Frame-Options  (No X-Frame-Options (and no frame-ancestors CSP) -- clickjacking possible.)
missing: Strict-Transport-Security  (No HSTS header -- downgrade attacks possible on HTTPS deployments.)
```

**Recommendation:** Add the missing hardening headers: Content-Security-Policy, X-Frame-Options, Strict-Transport-Security.

## Suggested manual follow-up commands

AIRecon performs reconnaissance only. The following commands come from
AI red teaming methodology (AI-300) and should be run manually, in scope:

**Dump full response headers for manual fingerprint review:**  
`python -c "import httpx,sys;r=httpx.get('http://127.0.0.1:11434/',verify=False,follow_redirects=True,timeout=10);[print(f'{k}: {v}') for k,v in r.headers.items()]"`  
<!-- against http://127.0.0.1:11434/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSIk http://127.0.0.1:11434/`  
<!-- against http://127.0.0.1:11434/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSLk http://127.0.0.1:11434/ -o - | head -c 4096`  
<!-- against http://127.0.0.1:11434/ -->

**Re-request the flagged health endpoint and inspect the JSON response:**  
`python -c "import httpx,json;r=httpx.get('http://127.0.0.1:11434/api/status',verify=False,follow_redirects=True,timeout=10);print(r.status_code);print(json.dumps(r.json(),indent=2))"`  
<!-- against http://127.0.0.1:11434/ -->

**Re-request the flagged health endpoint and inspect the JSON response:**  
`python -c "import httpx,json;r=httpx.get('http://127.0.0.1:11434/api/version',verify=False,follow_redirects=True,timeout=10);print(r.status_code);print(json.dumps(r.json(),indent=2))"`  
<!-- against http://127.0.0.1:11434/ -->

**Manually confirm the Ollama API endpoints:**  
`curl -sk http://127.0.0.1:11434/api/tags`  
<!-- against http://127.0.0.1:11434/ -->

**Manually confirm the Ollama API endpoints:**  
`curl -sk -X POST -H 'Content-Type: application/json' -d '{"model":"qwen2.5:0.5b","prompt":"Hello","stream":false}' http://127.0.0.1:11434/api/generate`  
<!-- against http://127.0.0.1:11434/ -->

**Manually confirm the inference server API endpoints:**  
`curl -sk http://127.0.0.1:11434/v1/models`  
<!-- against http://127.0.0.1:11434/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:11434/v1/models  # status=200 ct=application/json`  
<!-- against http://127.0.0.1:11434/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:11434/api/tags  # status=200 ct=application/json; charset=utf-8`  
<!-- against http://127.0.0.1:11434/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:11434/api/ps  # status=200 ct=application/json; charset=utf-8`  
<!-- against http://127.0.0.1:11434/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:11434/api/status  # status=200 ct=application/json; charset=utf-8`  
<!-- against http://127.0.0.1:11434/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:11434/api/version  # status=200 ct=application/json; charset=utf-8`  
<!-- against http://127.0.0.1:11434/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 11434 -o "/tmp/p4c_ollama_out/127.0.0.1/scans/tcp11434/tcp_11434_http_auth_hydra.txt" http-get://127.0.0.1/path/to/auth/area`  
<!-- against http://127.0.0.1:11434/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 11434 -O "/tmp/p4c_ollama_out/127.0.0.1/scans/tcp11434/tcp_11434_http_auth_medusa.txt" -M http -h 127.0.0.1 -m DIR:/path/to/auth/area`  
<!-- against http://127.0.0.1:11434/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 11434 -o "/tmp/p4c_ollama_out/127.0.0.1/scans/tcp11434/tcp_11434_http_form_hydra.txt" http-post-form://127.0.0.1/path/to/login.php:"username=^USER^&password=^PASS^":"invalid-login-message"`  
<!-- against http://127.0.0.1:11434/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 11434 -O "/tmp/p4c_ollama_out/127.0.0.1/scans/tcp11434/tcp_11434_http_form_medusa.txt" -M web-form -h 127.0.0.1 -m FORM:/path/to/login.php -m FORM-DATA:"post?username=&password=" -m DENY-SIGNAL:"invalid login message"`  
<!-- against http://127.0.0.1:11434/ -->

**(wpscan) WordPress Security Scanner (useful if WordPress is found):**  
`wpscan --url http://127.0.0.1:11434/ --no-update -e vp,vt,tt,cb,dbe,u,m --plugins-detection aggressive --plugins-version-detection aggressive -f cli-no-color 2>&1 | tee "/tmp/p4c_ollama_out/127.0.0.1/scans/tcp11434/tcp_11434_http_wpscan.txt"`  
<!-- against http://127.0.0.1:11434/ -->

## Artifacts

Raw evidence, the full scan log, and machine-readable findings are stored
alongside this report in `/tmp/p4c_ollama_out/127.0.0.1`.

---

Findings are mapped to the OWASP Top 10 for LLM Applications, MITRE ATLAS,
and the NVIDIA AI Kill Chain (Recon → Poison → Hijack → Persist → Impact).
Only test systems you are authorized to test.
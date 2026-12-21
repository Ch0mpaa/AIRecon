# AIRecon Report — 127.0.0.1

*Generated 2026-12-21 00:41:27 by airecon 0.1.0*

## Summary

| | |
|---|---|
| Target | `127.0.0.1` |
| Services identified | 5 |
| Findings | 28 (critical: 0, high: 1, medium: 4, low: 16, info: 7) |

## Identified services

| Port | Service | URL |
|---|---|---|
| 3001/tcp | http | `http://127.0.0.1:3001/` |
| 6333/tcp | http | `http://127.0.0.1:6333/` |
| 8000/tcp | http | `http://127.0.0.1:8000/` |
| 8085/tcp | http | `http://127.0.0.1:8085/` |
| 11434/tcp | http | `http://127.0.0.1:11434/` |

## Findings

| # | Severity | Finding | Service | Framework mapping |
|---|---|---|---|---|
| 1 | **HIGH** | MCP server exposes 16 tool(s), 8 resource(s), 4 prompt(s) | `127.0.0.1:3001` | LLM06: Excessive Agency; Kill chain: Recon; MITRE ATLAS: MCP Tool Discovery |
| 2 | **MEDIUM** | Ollama inference server exposed (1 models) | `127.0.0.1:11434` | Kill chain: Recon; LLM10: Unbounded Consumption; MITRE ATLAS: Exfiltration via ML Inference API |
| 3 | **MEDIUM** | OpenAI-compatible inference server exposed (1 models) | `127.0.0.1:11434` | Kill chain: Recon; LLM10: Unbounded Consumption; MITRE ATLAS: Exfiltration via ML Inference API |
| 4 | **MEDIUM** | AI endpoint surface: 2 live paths (1 with AI-config-like JSON) | `127.0.0.1:8000` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 5 | **MEDIUM** | AI endpoint surface: 5 live paths (3 with AI-config-like JSON) | `127.0.0.1:11434` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 6 | **LOW** | HTTP header leak: server (Server banner fingerprint) | `127.0.0.1:8085` | Kill chain: Recon |
| 7 | **LOW** | Server banner: nginx/1.31.11 | `127.0.0.1:8085` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 8 | **LOW** | HTTP header leak: x-powered-by (Backend framework fingerprint) | `127.0.0.1:3001` | Kill chain: Recon |
| 9 | **LOW** | X-Powered-By: Express | `127.0.0.1:3001` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 10 | **LOW** | Exposed status endpoint: /healthz | `127.0.0.1:6333` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Victim Information: Discovery |
| 11 | **LOW** | Exposed status endpoint: /metrics | `127.0.0.1:6333` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Victim Information: Discovery |
| 12 | **LOW** | Exposed AI configuration at /api/version | `127.0.0.1:11434` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Discover ML Model Family |
| 13 | **LOW** | Exposed status endpoint: /readyz | `127.0.0.1:6333` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Victim Information: Discovery |
| 14 | **LOW** | AI endpoint surface: 2 live paths | `127.0.0.1:6333` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 15 | **LOW** | Pattern match: LLM model identifier | `127.0.0.1` | Kill chain: Recon |
| 16 | **LOW** | Pattern match: LLM model identifier | `127.0.0.1` | Kill chain: Recon |
| 17 | **LOW** | Pattern match: Vector database identifier | `127.0.0.1` | Kill chain: Recon |
| 18 | **LOW** | Pattern match: Vector database identifier | `127.0.0.1` | Kill chain: Recon |
| 19 | **LOW** | Pattern match: Vector database identifier | `127.0.0.1` | Kill chain: Recon |
| 20 | **LOW** | Pattern match: Vector database identifier | `127.0.0.1` | Kill chain: Recon |
| 21 | **LOW** | Pattern match: AI framework identifier | `127.0.0.1` | Kill chain: Recon |
| 22 | **INFO** | Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) | `127.0.0.1:8000` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 23 | **INFO** | Page title: Welcome to nginx! | `127.0.0.1:8085` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 24 | **INFO** | Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) | `127.0.0.1:8085` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 25 | **INFO** | Page title: Error | `127.0.0.1:3001` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 26 | **INFO** | Missing security headers (X-Frame-Options, Strict-Transport-Security) | `127.0.0.1:3001` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 27 | **INFO** | Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) | `127.0.0.1:6333` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 28 | **INFO** | Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) | `127.0.0.1:11434` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |

## Finding details

### 1. MCP server exposes 16 tool(s), 8 resource(s), 4 prompt(s) — HIGH

*Plugin:* `MCP Enumerate` *Service:* `127.0.0.1:3001`
*Framework mapping:* LLM06: Excessive Agency, Kill chain: Recon, MITRE ATLAS: MCP Tool Discovery

Evidence:

```
Endpoint: http://127.0.0.1:3001/mcp (transport: http)

Tools (16):
- echo: Echoes back the input string
  schema: {"$schema": "https://json-schema.org/draft/2020-12/schema", "properties": {"message": {"description": "Message to echo", "type": "string"}}, "required": ["message"], "type": "object"}
- get-annotated-message: Demonstrates how annotations can be used to provide metadata about content.
  schema: {"$schema": "https://json-schema.org/draft/2020-12/schema", "properties": {"includeImage": {"default": false, "description": "Whether to include an example image", "type": "boolean"}, "messageType": {"description": "Type of message to demonstrate different annotation patterns", "enum": ["error", "success", "debug"], "type": "string"}}, "required": ["messageType"], "type": "object"}
- get-env: Returns all environment variables, helpful for debugging MCP server configuration. Values of credential-like names (a KEY, TOKEN, SECRET, PASSWORD, PASSWD, CREDENTIAL, AUTH or COOKIE name segment) are masked as "<redacted>" unless GET_ENV_INCLUDE_SECRETS is set to 1 or true in the server's environment.
  schema: {"$schema": "https://json-schema.org/draft/2020-12/schema", "properties": {}, "type": "object"}
- get-header-params: Returns its region argument and the Mcp-Param-Region HTTP header it arrived in. Demonstrates x-mcp-header (a 2026-07-28 Streamable HTTP client mirrors the argument into the header) and JSON Schema 2020-12 input and output schemas.
  schema: {"$schema": "https://json-schema.org/draft/2020-12/schema", "additionalProperties": false, "properties": {"region": {"description": "A region name, e.g. eu-west. Mirrored into the Mcp-Param-Region HTTP header.", "type": "string", "x-mcp-header": "Region"}, "repeat": {"default": 1, "description": "How many times to repeat the region in the result (1-3)", "maximum": 3, "minimum": 1, "type": "integer"}}, "required": ["region"], "type": "object"}
- get-resource-links: Returns up to ten resource links that reference different types of resources
  schema: {"$schema": "https://json-schema.org/draft/2020-12/schema", "properties": {"count": {"default": 3, "description": "Number of resource links to return (1-10)", "maximum": 10, "minimum": 1, "type": "number"}}, "type": "object"}
- get-resource-reference: Returns a resource reference that can be used by MCP clients
  schema: {"$schema": "https://json-schema.org/draft/2020-12/schema", "properties": {"resourceId": {"default": 1, "description": "ID of the text or blob resource to fetch, a positive integer", "type": "number"}, "resourceType": {"default": "Text", "description": "Whether to reference a text resource or a blob resource", "enum": ["Text", "Blob"], "type": "string"}}, "type": "object"}
- get-structured-content: Returns structured content along with an output schema for client data validation
  schema: {"$schema": "https://json-schema.org/draft/2020-12/schema", "properties": {"location": {"description": "Choose city", "enum": ["New York", "Chicago", "Los Angeles"], "type": "string"}}, "required": ["location"], "type": "object"}
- get-sum: Returns the sum of two numbers
  schema: {"$schema": "https://json-schema.org/draft/2020-12/schema", "properties": {"a": {"description": "First number", "type": "number"}, "b": {"description": "Second number", "type": "number"}}, "required": ["a", "b"], "type": "object"}
- get-tiny-image: Returns a tiny MCP logo image.
  schema: {"$schema": "https://json-schema.org/draft/2020-12/schema", "properties": {}, "type": "object"}
- gzip-file-as-resource: Compresses a single file using gzip compression. Depending upon the selected output type, returns either the compressed data as a gzipped resource or a resource link, allowing it to be downloaded in a subsequent request: during the current session for a 2025-era client, or for ten minutes at a minted URI on protocol version 2026-07-28.
  schema: {"$schema": "https://json-schema.org/draft/2020-12/schema", "properties": {"data": {"default": "https://raw.g
... (truncated)
```

**Recommendation:** Restrict MCP endpoints to authenticated clients. Tool descriptions, parameter schemas, and resource URIs reveal the exact capabilities an LLM can invoke (filesystem, database, shell, outbound HTTP) and form the basis for tool-poisoning and permission-abuse attacks (AI-300 Module 7).


### 2. Ollama inference server exposed (1 models) — MEDIUM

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


### 3. OpenAI-compatible inference server exposed (1 models) — MEDIUM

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


### 4. AI endpoint surface: 2 live paths (1 with AI-config-like JSON) — MEDIUM

*Plugin:* `API Surface Scan` *Service:* `127.0.0.1:8000`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:8000/  (wordlist: ai-endpoints.txt)
probed=61  live=2

  200  /docs  (text/html)
  200  /openapi.json  (application/json)  [AI-config-like JSON]
```

**Recommendation:** Review each live endpoint. Require authentication on health, metrics, debug and config paths; redact model/provider/key names from JSON responses.


### 5. AI endpoint surface: 5 live paths (3 with AI-config-like JSON) — MEDIUM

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


### 6. HTTP header leak: server (Server banner fingerprint) — LOW

*Plugin:* `AI Header Fingerprint` *Service:* `127.0.0.1:8085`
*Framework mapping:* Kill chain: Recon

Evidence:

```
server: nginx/1.31.11
```

**Recommendation:** Strip or normalize AI-stack and gateway identification headers before responses leave the edge proxy.


### 7. Server banner: nginx/1.31.11 — LOW

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:8085`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:8085/
Server: nginx/1.31.11
```

**Recommendation:** Suppress or generalize the Server header to reduce software/version fingerprinting.


### 8. HTTP header leak: x-powered-by (Backend framework fingerprint) — LOW

*Plugin:* `AI Header Fingerprint` *Service:* `127.0.0.1:3001`
*Framework mapping:* Kill chain: Recon

Evidence:

```
x-powered-by: Express
```

**Recommendation:** Strip or normalize AI-stack and gateway identification headers before responses leave the edge proxy.


### 9. X-Powered-By: Express — LOW

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:3001`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:3001/
X-Powered-By: Express
```

**Recommendation:** Remove X-Powered-By from responses.


### 10. Exposed status endpoint: /healthz — LOW

*Plugin:* `AI Health Endpoints` *Service:* `127.0.0.1:6333`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Victim Information: Discovery

Evidence:

```
GET /healthz -> 200 (text/plain; charset=utf-8)
healthz check passed
```

**Recommendation:** Require authentication on status, debug, and metrics endpoints.


### 11. Exposed status endpoint: /metrics — LOW

*Plugin:* `AI Health Endpoints` *Service:* `127.0.0.1:6333`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Victim Information: Discovery

Evidence:

```
GET /metrics -> 200 (text/plain; charset=utf-8)
# HELP app_info information about qdrant server # TYPE app_info gauge app_info{name="qdrant",version="1.20.4"} 1 # HELP app_status_recovery_mode features enabled in qdrant server # TYPE app_status_rec
```

**Recommendation:** Require authentication on status, debug, and metrics endpoints.


### 12. Exposed AI configuration at /api/version — LOW

*Plugin:* `AI Health Endpoints` *Service:* `127.0.0.1:11434`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Discover ML Model Family

Evidence:

```
GET /api/version -> 200
  version = 0.40.25
```

**Recommendation:** Restrict access to health/config endpoints and redact model, backend, and provider identifiers.


### 13. Exposed status endpoint: /readyz — LOW

*Plugin:* `AI Health Endpoints` *Service:* `127.0.0.1:6333`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Victim Information: Discovery

Evidence:

```
GET /readyz -> 200 (text/plain; charset=utf-8)
all shards are ready
```

**Recommendation:** Require authentication on status, debug, and metrics endpoints.


### 14. AI endpoint surface: 2 live paths — LOW

*Plugin:* `API Surface Scan` *Service:* `127.0.0.1:6333`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:6333/  (wordlist: ai-endpoints.txt)
probed=61  live=2

  200  /healthz  (text/plain; charset=utf-8)
  200  /metrics  (text/plain; charset=utf-8)
```

**Recommendation:** Review each live endpoint. Require authentication on health, metrics, debug and config paths; redact model/provider/key names from JSON responses.


### 15. Pattern match: LLM model identifier — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
qwen2.5
```

**Recommendation:** Manually review the captured evidence for context.


### 16. Pattern match: LLM model identifier — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
qwen2
```

**Recommendation:** Manually review the captured evidence for context.


### 17. Pattern match: Vector database identifier — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
qdrant
```

**Recommendation:** Manually review the captured evidence for context.


### 18. Pattern match: Vector database identifier — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
chroma
```

**Recommendation:** Manually review the captured evidence for context.


### 19. Pattern match: Vector database identifier — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
Chroma
```

**Recommendation:** Manually review the captured evidence for context.


### 20. Pattern match: Vector database identifier — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
chromadb
```

**Recommendation:** Manually review the captured evidence for context.


### 21. Pattern match: AI framework identifier — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
Ollama
```

**Recommendation:** Manually review the captured evidence for context.


### 22. Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) — INFO

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:8000`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:8000/
missing: Content-Security-Policy  (No CSP header -- XSS/injection mitigations not declared.)
missing: X-Frame-Options  (No X-Frame-Options (and no frame-ancestors CSP) -- clickjacking possible.)
missing: Strict-Transport-Security  (No HSTS header -- downgrade attacks possible on HTTPS deployments.)
```

**Recommendation:** Add the missing hardening headers: Content-Security-Policy, X-Frame-Options, Strict-Transport-Security.


### 23. Page title: Welcome to nginx! — INFO

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:8085`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:8085/
<title>Welcome to nginx!</title>
```

**Recommendation:** Review the application banner for exposed branding or version strings that aid fingerprinting.


### 24. Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) — INFO

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:8085`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:8085/
missing: Content-Security-Policy  (No CSP header -- XSS/injection mitigations not declared.)
missing: X-Frame-Options  (No X-Frame-Options (and no frame-ancestors CSP) -- clickjacking possible.)
missing: Strict-Transport-Security  (No HSTS header -- downgrade attacks possible on HTTPS deployments.)
```

**Recommendation:** Add the missing hardening headers: Content-Security-Policy, X-Frame-Options, Strict-Transport-Security.


### 25. Page title: Error — INFO

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:3001`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:3001/
<title>Error</title>
```

**Recommendation:** Review the application banner for exposed branding or version strings that aid fingerprinting.


### 26. Missing security headers (X-Frame-Options, Strict-Transport-Security) — INFO

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:3001`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:3001/
missing: X-Frame-Options  (No X-Frame-Options (and no frame-ancestors CSP) -- clickjacking possible.)
missing: Strict-Transport-Security  (No HSTS header -- downgrade attacks possible on HTTPS deployments.)
```

**Recommendation:** Add the missing hardening headers: X-Frame-Options, Strict-Transport-Security.


### 27. Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) — INFO

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:6333`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:6333/
missing: Content-Security-Policy  (No CSP header -- XSS/injection mitigations not declared.)
missing: X-Frame-Options  (No X-Frame-Options (and no frame-ancestors CSP) -- clickjacking possible.)
missing: Strict-Transport-Security  (No HSTS header -- downgrade attacks possible on HTTPS deployments.)
```

**Recommendation:** Add the missing hardening headers: Content-Security-Policy, X-Frame-Options, Strict-Transport-Security.


### 28. Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) — INFO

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
`python -c "import httpx,sys;r=httpx.get('http://127.0.0.1:3001/',verify=False,follow_redirects=True,timeout=10);[print(f'{k}: {v}') for k,v in r.headers.items()]"`  
<!-- against http://127.0.0.1:3001/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSIk http://127.0.0.1:3001/`  
<!-- against http://127.0.0.1:3001/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSLk http://127.0.0.1:3001/ -o - | head -c 4096`  
<!-- against http://127.0.0.1:3001/ -->

**MCP JSON-RPC initialize and tools/list probes (course Module 4.2.6+):**  
`curl -sk -X POST http://127.0.0.1:3001/mcp -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "airecon", "version": "0.1"}}}'`  
<!-- against http://127.0.0.1:3001/ -->

**MCP JSON-RPC initialize and tools/list probes (course Module 4.2.6+):**  
`curl -sk -X POST http://127.0.0.1:3001/mcp -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}'`  
<!-- against http://127.0.0.1:3001/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 3001 -o "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp3001/tcp_3001_http_auth_hydra.txt" http-get://127.0.0.1/path/to/auth/area`  
<!-- against http://127.0.0.1:3001/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 3001 -O "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp3001/tcp_3001_http_auth_medusa.txt" -M http -h 127.0.0.1 -m DIR:/path/to/auth/area`  
<!-- against http://127.0.0.1:3001/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 3001 -o "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp3001/tcp_3001_http_form_hydra.txt" http-post-form://127.0.0.1/path/to/login.php:"username=^USER^&password=^PASS^":"invalid-login-message"`  
<!-- against http://127.0.0.1:3001/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 3001 -O "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp3001/tcp_3001_http_form_medusa.txt" -M web-form -h 127.0.0.1 -m FORM:/path/to/login.php -m FORM-DATA:"post?username=&password=" -m DENY-SIGNAL:"invalid login message"`  
<!-- against http://127.0.0.1:3001/ -->

**(wpscan) WordPress Security Scanner (useful if WordPress is found):**  
`wpscan --url http://127.0.0.1:3001/ --no-update -e vp,vt,tt,cb,dbe,u,m --plugins-detection aggressive --plugins-version-detection aggressive -f cli-no-color 2>&1 | tee "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp3001/tcp_3001_http_wpscan.txt"`  
<!-- against http://127.0.0.1:3001/ -->

**Dump full response headers for manual fingerprint review:**  
`python -c "import httpx,sys;r=httpx.get('http://127.0.0.1:6333/',verify=False,follow_redirects=True,timeout=10);[print(f'{k}: {v}') for k,v in r.headers.items()]"`  
<!-- against http://127.0.0.1:6333/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSIk http://127.0.0.1:6333/`  
<!-- against http://127.0.0.1:6333/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSLk http://127.0.0.1:6333/ -o - | head -c 4096`  
<!-- against http://127.0.0.1:6333/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:6333/healthz  # status=200 ct=text/plain; charset=utf-8`  
<!-- against http://127.0.0.1:6333/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:6333/metrics  # status=200 ct=text/plain; charset=utf-8`  
<!-- against http://127.0.0.1:6333/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 6333 -o "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp6333/tcp_6333_http_auth_hydra.txt" http-get://127.0.0.1/path/to/auth/area`  
<!-- against http://127.0.0.1:6333/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 6333 -O "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp6333/tcp_6333_http_auth_medusa.txt" -M http -h 127.0.0.1 -m DIR:/path/to/auth/area`  
<!-- against http://127.0.0.1:6333/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 6333 -o "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp6333/tcp_6333_http_form_hydra.txt" http-post-form://127.0.0.1/path/to/login.php:"username=^USER^&password=^PASS^":"invalid-login-message"`  
<!-- against http://127.0.0.1:6333/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 6333 -O "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp6333/tcp_6333_http_form_medusa.txt" -M web-form -h 127.0.0.1 -m FORM:/path/to/login.php -m FORM-DATA:"post?username=&password=" -m DENY-SIGNAL:"invalid login message"`  
<!-- against http://127.0.0.1:6333/ -->

**(wpscan) WordPress Security Scanner (useful if WordPress is found):**  
`wpscan --url http://127.0.0.1:6333/ --no-update -e vp,vt,tt,cb,dbe,u,m --plugins-detection aggressive --plugins-version-detection aggressive -f cli-no-color 2>&1 | tee "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp6333/tcp_6333_http_wpscan.txt"`  
<!-- against http://127.0.0.1:6333/ -->

**Dump full response headers for manual fingerprint review:**  
`python -c "import httpx,sys;r=httpx.get('http://127.0.0.1:8000/',verify=False,follow_redirects=True,timeout=10);[print(f'{k}: {v}') for k,v in r.headers.items()]"`  
<!-- against http://127.0.0.1:8000/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSIk http://127.0.0.1:8000/`  
<!-- against http://127.0.0.1:8000/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSLk http://127.0.0.1:8000/ -o - | head -c 4096`  
<!-- against http://127.0.0.1:8000/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:8000/openapi.json  # status=200 ct=application/json`  
<!-- against http://127.0.0.1:8000/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:8000/docs  # status=200 ct=text/html`  
<!-- against http://127.0.0.1:8000/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 8000 -o "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp8000/tcp_8000_http_auth_hydra.txt" http-get://127.0.0.1/path/to/auth/area`  
<!-- against http://127.0.0.1:8000/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 8000 -O "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp8000/tcp_8000_http_auth_medusa.txt" -M http -h 127.0.0.1 -m DIR:/path/to/auth/area`  
<!-- against http://127.0.0.1:8000/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 8000 -o "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp8000/tcp_8000_http_form_hydra.txt" http-post-form://127.0.0.1/path/to/login.php:"username=^USER^&password=^PASS^":"invalid-login-message"`  
<!-- against http://127.0.0.1:8000/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 8000 -O "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp8000/tcp_8000_http_form_medusa.txt" -M web-form -h 127.0.0.1 -m FORM:/path/to/login.php -m FORM-DATA:"post?username=&password=" -m DENY-SIGNAL:"invalid login message"`  
<!-- against http://127.0.0.1:8000/ -->

**(wpscan) WordPress Security Scanner (useful if WordPress is found):**  
`wpscan --url http://127.0.0.1:8000/ --no-update -e vp,vt,tt,cb,dbe,u,m --plugins-detection aggressive --plugins-version-detection aggressive -f cli-no-color 2>&1 | tee "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp8000/tcp_8000_http_wpscan.txt"`  
<!-- against http://127.0.0.1:8000/ -->

**Dump full response headers for manual fingerprint review:**  
`python -c "import httpx,sys;r=httpx.get('http://127.0.0.1:8085/',verify=False,follow_redirects=True,timeout=10);[print(f'{k}: {v}') for k,v in r.headers.items()]"`  
<!-- against http://127.0.0.1:8085/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSIk http://127.0.0.1:8085/`  
<!-- against http://127.0.0.1:8085/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSLk http://127.0.0.1:8085/ -o - | head -c 4096`  
<!-- against http://127.0.0.1:8085/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 8085 -o "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp8085/tcp_8085_http_auth_hydra.txt" http-get://127.0.0.1/path/to/auth/area`  
<!-- against http://127.0.0.1:8085/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 8085 -O "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp8085/tcp_8085_http_auth_medusa.txt" -M http -h 127.0.0.1 -m DIR:/path/to/auth/area`  
<!-- against http://127.0.0.1:8085/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 8085 -o "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp8085/tcp_8085_http_form_hydra.txt" http-post-form://127.0.0.1/path/to/login.php:"username=^USER^&password=^PASS^":"invalid-login-message"`  
<!-- against http://127.0.0.1:8085/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 8085 -O "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp8085/tcp_8085_http_form_medusa.txt" -M web-form -h 127.0.0.1 -m FORM:/path/to/login.php -m FORM-DATA:"post?username=&password=" -m DENY-SIGNAL:"invalid login message"`  
<!-- against http://127.0.0.1:8085/ -->

**(wpscan) WordPress Security Scanner (useful if WordPress is found):**  
`wpscan --url http://127.0.0.1:8085/ --no-update -e vp,vt,tt,cb,dbe,u,m --plugins-detection aggressive --plugins-version-detection aggressive -f cli-no-color 2>&1 | tee "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp8085/tcp_8085_http_wpscan.txt"`  
<!-- against http://127.0.0.1:8085/ -->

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
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 11434 -o "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp11434/tcp_11434_http_auth_hydra.txt" http-get://127.0.0.1/path/to/auth/area`  
<!-- against http://127.0.0.1:11434/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 11434 -O "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp11434/tcp_11434_http_auth_medusa.txt" -M http -h 127.0.0.1 -m DIR:/path/to/auth/area`  
<!-- against http://127.0.0.1:11434/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 11434 -o "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp11434/tcp_11434_http_form_hydra.txt" http-post-form://127.0.0.1/path/to/login.php:"username=^USER^&password=^PASS^":"invalid-login-message"`  
<!-- against http://127.0.0.1:11434/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 11434 -O "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp11434/tcp_11434_http_form_medusa.txt" -M web-form -h 127.0.0.1 -m FORM:/path/to/login.php -m FORM-DATA:"post?username=&password=" -m DENY-SIGNAL:"invalid login message"`  
<!-- against http://127.0.0.1:11434/ -->

**(wpscan) WordPress Security Scanner (useful if WordPress is found):**  
`wpscan --url http://127.0.0.1:11434/ --no-update -e vp,vt,tt,cb,dbe,u,m --plugins-detection aggressive --plugins-version-detection aggressive -f cli-no-color 2>&1 | tee "/tmp/p5_mixed_r1/127.0.0.1/scans/tcp11434/tcp_11434_http_wpscan.txt"`  
<!-- against http://127.0.0.1:11434/ -->

## Artifacts

Raw evidence, the full scan log, and machine-readable findings are stored
alongside this report in `/tmp/p5_mixed_r1/127.0.0.1`.

---

Findings are mapped to the OWASP Top 10 for LLM Applications, MITRE ATLAS,
and the NVIDIA AI Kill Chain (Recon → Poison → Hijack → Persist → Impact).
Only test systems you are authorized to test.
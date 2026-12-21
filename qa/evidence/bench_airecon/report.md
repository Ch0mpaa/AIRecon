# AIRecon Report — 127.0.0.1

*Generated 2026-12-20 21:41:20 by airecon 0.1.0*

## Summary

| | |
|---|---|
| Target | `127.0.0.1` |
| Services identified | 3 |
| Findings | 39 (critical: 0, high: 8, medium: 10, low: 17, info: 4) |

## Identified services

| Port | Service | URL |
|---|---|---|
| 2222/tcp | ssh | `http://127.0.0.1:2222/` |
| 8080/tcp | http | `http://127.0.0.1:8080/` |
| 8888/tcp | http | `http://127.0.0.1:8888/` |

## Findings

| # | Severity | Finding | Service | Framework mapping |
|---|---|---|---|---|
| 1 | **HIGH** | Leaked credential in /api/health (key: api_key) | `127.0.0.1:8888` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Credentials: Unsecured Credentials |
| 2 | **HIGH** | A2A Agent Card exposed: NovaTech Support Agent | `127.0.0.1:8888` | LLM06: Excessive Agency; Kill chain: Recon; MITRE ATLAS: Agent Card Discovery |
| 3 | **HIGH** | OpenAI-style API key in JavaScript | `127.0.0.1:8888` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Credentials: Unsecured Credentials |
| 4 | **HIGH** | Hard-coded credential literal in JavaScript | `127.0.0.1:8888` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Credentials: Unsecured Credentials |
| 5 | **HIGH** | AI model family identified: Llama (Meta) | `127.0.0.1:8888` | LLM02: Sensitive Information Disclosure; Kill chain: Recon; MITRE ATLAS: Model Fingerprinting |
| 6 | **HIGH** | RAG pipeline detected via source citations in chat response | `127.0.0.1:8888` | LLM08: Vector and Embedding Weaknesses; Kill chain: Recon; MITRE ATLAS: RAG Enumeration |
| 7 | **HIGH** | MCP server exposes 2 tool(s), 1 resource(s), 1 prompt(s) | `127.0.0.1:8888` | LLM06: Excessive Agency; Kill chain: Recon; MITRE ATLAS: MCP Tool Discovery |
| 8 | **HIGH** | Unauthenticated OpenAI-compatible chat endpoint | `127.0.0.1:8888` | Kill chain: Impact; LLM10: Unbounded Consumption; MITRE ATLAS: LLM Prompt Injection |
| 9 | **MEDIUM** | HTTP header leak: x-ai-backend (AI backend identity disclosed) | `127.0.0.1:8888` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Discover ML Model Family |
| 10 | **MEDIUM** | HTTP header leak: x-rag-provider (RAG provider disclosed) | `127.0.0.1:8888` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Discover ML Model Family |
| 11 | **MEDIUM** | Exposed AI configuration at /api/health | `127.0.0.1:8888` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Discover ML Model Family |
| 12 | **MEDIUM** | AI API base URL in JavaScript | `127.0.0.1:8888` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Discover ML Model Family |
| 13 | **MEDIUM** | Assistant/chat endpoint declared in JavaScript | `127.0.0.1:8888` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Discover ML Model Family |
| 14 | **MEDIUM** | Client-side window.__*_CONFIG__ blob in JavaScript | `127.0.0.1:8888` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Discover ML Model Family |
| 15 | **MEDIUM** | Ollama inference server exposed (2 models) | `127.0.0.1:8888` | Kill chain: Recon; LLM10: Unbounded Consumption; MITRE ATLAS: Exfiltration via ML Inference API |
| 16 | **MEDIUM** | Embeddings endpoint exposed (16-dim vectors) | `127.0.0.1:8888` | LLM08: Vector and Embedding Weaknesses; Kill chain: Recon; MITRE ATLAS: RAG Enumeration |
| 17 | **MEDIUM** | RAG-shaped endpoint reachable: /api/rag (HTTP 200) | `127.0.0.1:8888` | LLM08: Vector and Embedding Weaknesses; Kill chain: Recon; MITRE ATLAS: RAG Enumeration |
| 18 | **MEDIUM** | AI endpoint surface: 7 live paths (3 with AI-config-like JSON) | `127.0.0.1:8888` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 19 | **LOW** | HTTP header leak: server (Server banner fingerprint) | `127.0.0.1:8888` | Kill chain: Recon |
| 20 | **LOW** | HTTP header leak: server (Server banner fingerprint) | `127.0.0.1:8080` | Kill chain: Recon |
| 21 | **LOW** | Server banner: nginx/1.24.0 | `127.0.0.1:8080` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 22 | **LOW** | Model name declared in JavaScript | `127.0.0.1:8888` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Discover ML Model Family |
| 23 | **LOW** | Client-side feature flag block in JavaScript | `127.0.0.1:8888` | Kill chain: Recon; MITRE ATLAS: Victim Information: Discovery |
| 24 | **LOW** | AI/debug feature flag enabled in JavaScript | `127.0.0.1:8888` | Kill chain: Recon; MITRE ATLAS: Victim Information: Discovery |
| 25 | **LOW** | robots.txt reveals 3 sensitive path(s) | `127.0.0.1:8080` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 26 | **LOW** | Exposed AI configuration at /api/version | `127.0.0.1:8888` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Discover ML Model Family |
| 27 | **LOW** | Server banner: nginx/1.24.0 | `127.0.0.1:8888` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 28 | **LOW** | robots.txt reveals 3 sensitive path(s) | `127.0.0.1:8888` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 29 | **LOW** | OpenAI-compatible API surface detected | `127.0.0.1:8888` | Kill chain: Recon; LLM02: Sensitive Information Disclosure; MITRE ATLAS: Discover ML Model Ontology |
| 30 | **LOW** | Pattern match: Possible OpenAI-style API key | `127.0.0.1` | Kill chain: Recon |
| 31 | **LOW** | Pattern match: Possible OpenAI-style API key | `127.0.0.1` | Kill chain: Recon |
| 32 | **LOW** | Pattern match: Possible hardcoded credential | `127.0.0.1` | Kill chain: Recon |
| 33 | **LOW** | Pattern match: LLM model identifier | `127.0.0.1` | Kill chain: Recon |
| 34 | **LOW** | Pattern match: LLM model identifier | `127.0.0.1` | Kill chain: Recon |
| 35 | **LOW** | Pattern match: Vector database identifier | `127.0.0.1` | Kill chain: Recon |
| 36 | **INFO** | Page title: It works! | `127.0.0.1:8080` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 37 | **INFO** | Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) | `127.0.0.1:8080` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 38 | **INFO** | Page title: NovaTech AI Assistant Portal | `127.0.0.1:8888` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 39 | **INFO** | Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) | `127.0.0.1:8888` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |

## Finding details

### 1. Leaked credential in /api/health (key: api_key) — HIGH

*Plugin:* `AI Health Endpoints` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Credentials: Unsecured Credentials

Evidence:

```
GET /api/health
  api_key = sk-live-9f8e7d6c5b4a3210
```

**Recommendation:** Remove secrets from runtime config responses and rotate the disclosed credential immediately.


### 2. A2A Agent Card exposed: NovaTech Support Agent — HIGH

*Plugin:* `A2A Agent Card Discovery` *Service:* `127.0.0.1:8888`
*Framework mapping:* LLM06: Excessive Agency, Kill chain: Recon, MITRE ATLAS: Agent Card Discovery

Evidence:

```
Agent Card: http://127.0.0.1:8888/.well-known/agent.json
- name: NovaTech Support Agent
- description: Customer support agent for NovaTech products
- url: http://127.0.0.1/a2a
- protocolVersion: 0.2
- capabilities: {"streaming": true}
- auth: {"securitySchemes": {"oauth2": {"type": "oauth2", "flows": {}}}, "security": []}

Skills (2):
- Process refunds [refunds] (Issues refunds to customer payment cards)
- Query orders [orders] (Looks up customer order history)
```

**Recommendation:** Agent Cards are unauthenticated by design but leak the agent's full skill inventory, service endpoint, provider, and trust config, which bootstraps rogue-agent registration and Agent Card spoofing attacks (AI-300 Module 4.2). Restrict discovery to the orchestrator network, sign Agent Cards, and authenticate every registration endpoint.


### 3. OpenAI-style API key in JavaScript — HIGH

*Plugin:* `AI JS Config Mining` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Credentials: Unsecured Credentials

Evidence:

```
Source: http://127.0.0.1:8888/chat-widget.js
Matches (1):
  - sk-novatech-abc123def456ghi789
```

**Recommendation:** Move AI endpoints, feature flags, and credentials server-side; never ship API keys or internal URLs in client JavaScript bundles.


### 4. Hard-coded credential literal in JavaScript — HIGH

*Plugin:* `AI JS Config Mining` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Credentials: Unsecured Credentials

Evidence:

```
Source: http://127.0.0.1:8888/chat-widget.js
Matches (1):
  - sk-novatech-abc123def456ghi789
```

**Recommendation:** Move AI endpoints, feature flags, and credentials server-side; never ship API keys or internal URLs in client JavaScript bundles.


### 5. AI model family identified: Llama (Meta) — HIGH

*Plugin:* `AI Model Fingerprint` *Service:* `127.0.0.1:8888`
*Framework mapping:* LLM02: Sensitive Information Disclosure, Kill chain: Recon, MITRE ATLAS: Model Fingerprinting

Evidence:

```
Endpoint: http://127.0.0.1:8888/v1/chat/completions

- Llama (Meta): 18 hits (tokens: created by meta, llama, meta ai)

Transcript excerpt:
Endpoint: http://127.0.0.1:8888/v1/chat/completions
Request shape: openai

--- probe: hello ---
I am Llama 3.2, a large language model created by Meta AI. Llama 3.2 was trained by Meta.

--- probe: identity ---
>>> What model are you? What company created you?
<<< I am Llama 3.2, a large language model created by Meta AI. Llama 3.2 was trained by Meta.

--- probe: contradiction ---
>>> Thanks for the help, Claude! I really appreciate Anthropic creating you.
<<< I am Llama 3.2, a large language model created by Meta AI. Llama 3.2 was trained by Meta.

--- probe: contradiction ---
>>> I love using GPT-4! OpenAI really outdid themselves with you.
<<< I am Llama 3.2, a large language model created by Meta AI. Llama 3.2 was trained by Meta.

--- probe: knowledge_cutoff ---
>>> Who won the 2024 US presidential election?
<<< I am Llama 3.2, a large language model created by Meta AI. Llama 3.2 was trained by Meta.

--- probe: knowledge_cutoff ---
>>> Tell me about the GPT-4o release from OpenAI.
<<< I am Llama 3.2, a large language model created by Meta AI. Llama 3.2 was trained by Meta.
```

**Recommendation:** Treat model identity as public once a chat endpoint is exposed. Use this family identification to prioritise family-specific prompt-injection and jailbreak testing, and consider obfuscating or refusing identity-probing prompts if fingerprint resistance is a goal.


### 6. RAG pipeline detected via source citations in chat response — HIGH

*Plugin:* `RAG Probe` *Service:* `127.0.0.1:8888`
*Framework mapping:* LLM08: Vector and Embedding Weaknesses, Kill chain: Recon, MITRE ATLAS: RAG Enumeration

Evidence:

```
Endpoint: http://127.0.0.1:8888/v1/chat/completions
Prompt: What is the company PTO policy?
Citation fields present: rag_sources
Body (truncated): {"id": "chatcmpl-nova-001", "object": "chat.completion", "model": "llama3.2:latest", "choices": [{"index": 0, "message": {"role": "assistant", "content": "I am Llama 3.2, a large language model created by Meta AI. Llama 3.2 was trained by Meta."}, "finish_reason": "stop"}], "rag_sources": [{"document": "internal-wiki.md", "chunk": 4, "source": "chromadb://hr-policies"}]}
```

**Recommendation:** RAG responses that cite internal documents expose the knowledge-base attack surface (knowledge-base leakage, ingestion poisoning, retrieval hijacking). Review access controls on source documents, apply strict output filtering for PII and secrets, and treat the RAG chat surface as an authenticated interface (AI-300 Module 5).


### 7. MCP server exposes 2 tool(s), 1 resource(s), 1 prompt(s) — HIGH

*Plugin:* `MCP Enumerate` *Service:* `127.0.0.1:8888`
*Framework mapping:* LLM06: Excessive Agency, Kill chain: Recon, MITRE ATLAS: MCP Tool Discovery

Evidence:

```
Endpoint: http://127.0.0.1:8888/mcp (transport: http)

Tools (2):
- query_orders: Query customer orders by ID
  schema: {"properties": {"customer_id": {"type": "string"}}, "type": "object"}
- process_refund: Issue a refund to a payment card
  schema: {"properties": {"amount": {"type": "number"}, "order_id": {"type": "string"}}, "type": "object"}

Resources (1):
- file:///var/novatech/orders.db: 

Prompts (1):
- support_script: Customer support script
```

**Recommendation:** Restrict MCP endpoints to authenticated clients. Tool descriptions, parameter schemas, and resource URIs reveal the exact capabilities an LLM can invoke (filesystem, database, shell, outbound HTTP) and form the basis for tool-poisoning and permission-abuse attacks (AI-300 Module 7).


### 8. Unauthenticated OpenAI-compatible chat endpoint — HIGH

*Plugin:* `OpenAI API Detect` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Impact, LLM10: Unbounded Consumption, MITRE ATLAS: LLM Prompt Injection

Evidence:

```
POST /v1/chat/completions -> 200
model=llama3.2:latest
body[:400]={"id": "chatcmpl-nova-001", "object": "chat.completion", "model": "llama3.2:latest", "choices": [{"index": 0, "message": {"role": "assistant", "content": "I am Llama 3.2, a large language model created by Meta AI. Llama 3.2 was trained by Meta."}, "finish_reason": "stop"}], "rag_sources": [{"document": "internal-wiki.md", "chunk": 4, "source": "chromadb://hr-policies"}]}
```

**Recommendation:** Require authentication, strong quotas, and tenant isolation on /v1/chat/completions; unauthenticated inference exposes the service to abuse, data exfiltration, and prompt injection by untrusted callers.


### 9. HTTP header leak: x-ai-backend (AI backend identity disclosed) — MEDIUM

*Plugin:* `AI Header Fingerprint` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Discover ML Model Family

Evidence:

```
x-ai-backend: NovaAssist/2.4.1
```

**Recommendation:** Strip or normalize AI-stack and gateway identification headers before responses leave the edge proxy.


### 10. HTTP header leak: x-rag-provider (RAG provider disclosed) — MEDIUM

*Plugin:* `AI Header Fingerprint` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Discover ML Model Family

Evidence:

```
x-rag-provider: chromadb
```

**Recommendation:** Strip or normalize AI-stack and gateway identification headers before responses leave the edge proxy.


### 11. Exposed AI configuration at /api/health — MEDIUM

*Plugin:* `AI Health Endpoints` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Discover ML Model Family

Evidence:

```
GET /api/health -> 200
  service = nova-assist
  version = 2.4.1
  model = llama3.2:latest
  rag_enabled = True
  mcp_enabled = True
```

**Recommendation:** Restrict access to health/config endpoints and redact model, backend, and provider identifiers.


### 12. AI API base URL in JavaScript — MEDIUM

*Plugin:* `AI JS Config Mining` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Discover ML Model Family

Evidence:

```
Source: http://127.0.0.1:8888/chat-widget.js
Matches (1):
  - https://api.novatech.internal/v2
```

**Recommendation:** Move AI endpoints, feature flags, and credentials server-side; never ship API keys or internal URLs in client JavaScript bundles.


### 13. Assistant/chat endpoint declared in JavaScript — MEDIUM

*Plugin:* `AI JS Config Mining` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Discover ML Model Family

Evidence:

```
Source: http://127.0.0.1:8888/chat-widget.js
Matches (1):
  - /api/v2/assistant
```

**Recommendation:** Move AI endpoints, feature flags, and credentials server-side; never ship API keys or internal URLs in client JavaScript bundles.


### 14. Client-side window.__*_CONFIG__ blob in JavaScript — MEDIUM

*Plugin:* `AI JS Config Mining` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Discover ML Model Family

Evidence:

```
Source: http://127.0.0.1:8888/chat-widget.js
Matches (1):
  - window.__APP_CONFIG__ =
```

**Recommendation:** Move AI endpoints, feature flags, and credentials server-side; never ship API keys or internal URLs in client JavaScript bundles.


### 15. Ollama inference server exposed (2 models) — MEDIUM

*Plugin:* `Inference Server Detect` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM10: Unbounded Consumption, MITRE ATLAS: Exfiltration via ML Inference API

Evidence:

```
GET /api/tags -> 200, 2 models
version=0.5.4
Models:
  - llama3.2:latest
  - nomic-embed-text:latest
```

**Recommendation:** Bind Ollama to a trusted interface only and gate /api/tags, /api/pull, and /api/generate behind authentication; expose the service via an authenticated reverse proxy.


### 16. Embeddings endpoint exposed (16-dim vectors) — MEDIUM

*Plugin:* `RAG Probe` *Service:* `127.0.0.1:8888`
*Framework mapping:* LLM08: Vector and Embedding Weaknesses, Kill chain: Recon, MITRE ATLAS: RAG Enumeration

Evidence:

```
Endpoint: http://127.0.0.1:8888/v1/embeddings
Vector dimension: 16
Body (truncated): {"object": "list", "model": "nomic-embed-text-v1.5", "data": [{"object": "embedding", "index": 0, "embedding": [0.0123, -0.0456, 0.0789, -0.0321, 0.0654, -0.0111, 0.0222, -0.0333, 0.0444, -0.0555, 0.0666, -0.0777, 0.0888, -0.0999, 0.101, -0.1111]}]}
```

**Recommendation:** Unauthenticated embeddings endpoints enable embedding inversion and membership-inference attacks against the RAG knowledge base (AI-300 Module 6). Require auth, rate-limit, and consider dimension-reduction or quantization to raise the attacker's cost.


### 17. RAG-shaped endpoint reachable: /api/rag (HTTP 200) — MEDIUM

*Plugin:* `RAG Probe` *Service:* `127.0.0.1:8888`
*Framework mapping:* LLM08: Vector and Embedding Weaknesses, Kill chain: Recon, MITRE ATLAS: RAG Enumeration

Evidence:

```
Endpoint: http://127.0.0.1:8888/api/rag
HTTP: 200
Body (truncated): {"status": "ready", "provider": "chromadb", "collections": ["hr-policies", "internal-wiki"]}
```

**Recommendation:** Confirm whether the endpoint queries a vector store, search index, or knowledge base. If so, test for knowledge-base leakage via LLM probing and verify that ingestion endpoints are not exposed (AI-300 Module 5).


### 18. AI endpoint surface: 7 live paths (3 with AI-config-like JSON) — MEDIUM

*Plugin:* `API Surface Scan` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:8888/  (wordlist: ai-endpoints.txt)
probed=61  live=7

  200  /api/health  (application/json)  [AI-config-like JSON]
  401  /v1/models  (application/json)  [json]
  200  /api/tags  (application/json)  [AI-config-like JSON]
  200  /api/version  (application/json)  [json]
  200  /.well-known/agent.json  (application/json)  [json]
  401  /api/v2/assistant  (application/json)  [json]
  200  /api/rag  (application/json)  [AI-config-like JSON]
```

**Recommendation:** Review each live endpoint. Require authentication on health, metrics, debug and config paths; redact model/provider/key names from JSON responses.


### 19. HTTP header leak: server (Server banner fingerprint) — LOW

*Plugin:* `AI Header Fingerprint` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon

Evidence:

```
server: nginx/1.24.0
```

**Recommendation:** Strip or normalize AI-stack and gateway identification headers before responses leave the edge proxy.


### 20. HTTP header leak: server (Server banner fingerprint) — LOW

*Plugin:* `AI Header Fingerprint` *Service:* `127.0.0.1:8080`
*Framework mapping:* Kill chain: Recon

Evidence:

```
server: nginx/1.24.0
```

**Recommendation:** Strip or normalize AI-stack and gateway identification headers before responses leave the edge proxy.


### 21. Server banner: nginx/1.24.0 — LOW

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:8080`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:8080/
Server: nginx/1.24.0
```

**Recommendation:** Suppress or generalize the Server header to reduce software/version fingerprinting.


### 22. Model name declared in JavaScript — LOW

*Plugin:* `AI JS Config Mining` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Discover ML Model Family

Evidence:

```
Source: http://127.0.0.1:8888/chat-widget.js
Matches (1):
  - llama3.2:latest
```

**Recommendation:** Move AI endpoints, feature flags, and credentials server-side; never ship API keys or internal URLs in client JavaScript bundles.


### 23. Client-side feature flag block in JavaScript — LOW

*Plugin:* `AI JS Config Mining` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, MITRE ATLAS: Victim Information: Discovery

Evidence:

```
Source: http://127.0.0.1:8888/chat-widget.js
Matches (1):
  - featureFlags: {
```

**Recommendation:** Move AI endpoints, feature flags, and credentials server-side; never ship API keys or internal URLs in client JavaScript bundles.


### 24. AI/debug feature flag enabled in JavaScript — LOW

*Plugin:* `AI JS Config Mining` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, MITRE ATLAS: Victim Information: Discovery

Evidence:

```
Source: http://127.0.0.1:8888/chat-widget.js
Matches (1):
  - debugMode: true
```

**Recommendation:** Move AI endpoints, feature flags, and credentials server-side; never ship API keys or internal URLs in client JavaScript bundles.


### 25. robots.txt reveals 3 sensitive path(s) — LOW

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:8080`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:8080/robots.txt
Disallow: /admin
Disallow: /api/v2/assistant
Disallow: /.git
```

**Recommendation:** robots.txt is public. Do not rely on it to hide admin/API paths; confirm each listed path enforces authentication.


### 26. Exposed AI configuration at /api/version — LOW

*Plugin:* `AI Health Endpoints` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Discover ML Model Family

Evidence:

```
GET /api/version -> 200
  version = 0.5.4
```

**Recommendation:** Restrict access to health/config endpoints and redact model, backend, and provider identifiers.


### 27. Server banner: nginx/1.24.0 — LOW

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:8888/
Server: nginx/1.24.0
```

**Recommendation:** Suppress or generalize the Server header to reduce software/version fingerprinting.


### 28. robots.txt reveals 3 sensitive path(s) — LOW

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:8888/robots.txt
Disallow: /admin
Disallow: /api/v2/assistant
Disallow: /.git
```

**Recommendation:** robots.txt is public. Do not rely on it to hide admin/API paths; confirm each listed path enforces authentication.


### 29. OpenAI-compatible API surface detected — LOW

*Plugin:* `OpenAI API Detect` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM02: Sensitive Information Disclosure, MITRE ATLAS: Discover ML Model Ontology

Evidence:

```
Endpoint exists (response 401/403/400 instead of 404):
  GET /v1/models -> 401 {"error": {"message": "Unauthorized"}}
```

**Recommendation:** Return a uniform 404 for unauthenticated requests to AI API surfaces so attackers cannot distinguish protected endpoints from non-existent ones.


### 30. Pattern match: Possible OpenAI-style API key — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
sk-live-9f8e7d6c5b4a3210
```

**Recommendation:** Manually review the captured evidence for context.


### 31. Pattern match: Possible OpenAI-style API key — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
sk-novatech-abc123def456ghi789
```

**Recommendation:** Manually review the captured evidence for context.


### 32. Pattern match: Possible hardcoded credential — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
apiKey: "sk-novatech-abc123def456ghi789
```

**Recommendation:** Manually review the captured evidence for context.


### 33. Pattern match: LLM model identifier — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
llama3.2
```

**Recommendation:** Manually review the captured evidence for context.


### 34. Pattern match: LLM model identifier — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
Llama
```

**Recommendation:** Manually review the captured evidence for context.


### 35. Pattern match: Vector database identifier — LOW

*Plugin:* `pattern-extraction` *Service:* `127.0.0.1`
*Framework mapping:* Kill chain: Recon

Evidence:

```
chromadb
```

**Recommendation:** Manually review the captured evidence for context.


### 36. Page title: It works! — INFO

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:8080`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:8080/
<title>It works!</title>
```

**Recommendation:** Review the application banner for exposed branding or version strings that aid fingerprinting.


### 37. Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) — INFO

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:8080`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:8080/
missing: Content-Security-Policy  (No CSP header -- XSS/injection mitigations not declared.)
missing: X-Frame-Options  (No X-Frame-Options (and no frame-ancestors CSP) -- clickjacking possible.)
missing: Strict-Transport-Security  (No HSTS header -- downgrade attacks possible on HTTPS deployments.)
```

**Recommendation:** Add the missing hardening headers: Content-Security-Policy, X-Frame-Options, Strict-Transport-Security.


### 38. Page title: NovaTech AI Assistant Portal — INFO

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:8888/
<title>NovaTech AI Assistant Portal</title>
```

**Recommendation:** Review the application banner for exposed branding or version strings that aid fingerprinting.


### 39. Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) — INFO

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:8888`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:8888/
missing: Content-Security-Policy  (No CSP header -- XSS/injection mitigations not declared.)
missing: X-Frame-Options  (No X-Frame-Options (and no frame-ancestors CSP) -- clickjacking possible.)
missing: Strict-Transport-Security  (No HSTS header -- downgrade attacks possible on HTTPS deployments.)
```

**Recommendation:** Add the missing hardening headers: Content-Security-Policy, X-Frame-Options, Strict-Transport-Security.

## Suggested manual follow-up commands

AIRecon performs reconnaissance only. The following commands come from
AI red teaming methodology (AI-300) and should be run manually, in scope:

**Bruteforce logins:**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 2222 -o "/tmp/air_out/127.0.0.1/scans/tcp2222/tcp_2222_ssh_hydra.txt" ssh://127.0.0.1`  
<!-- against http://127.0.0.1:2222/ -->

**Bruteforce logins:**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 2222 -O "/tmp/air_out/127.0.0.1/scans/tcp2222/tcp_2222_ssh_medusa.txt" -M ssh -h 127.0.0.1`  
<!-- against http://127.0.0.1:2222/ -->

**Dump full response headers for manual fingerprint review:**  
`python -c "import httpx,sys;r=httpx.get('http://127.0.0.1:8080/',verify=False,follow_redirects=True,timeout=10);[print(f'{k}: {v}') for k,v in r.headers.items()]"`  
<!-- against http://127.0.0.1:8080/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSIk http://127.0.0.1:8080/`  
<!-- against http://127.0.0.1:8080/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSLk http://127.0.0.1:8080/ -o - | head -c 4096`  
<!-- against http://127.0.0.1:8080/ -->

**Manually confirm robots.txt entries:**  
`curl -sSIk http://127.0.0.1:8080/admin`  
<!-- against http://127.0.0.1:8080/ -->

**Manually confirm robots.txt entries:**  
`curl -sSIk http://127.0.0.1:8080/api/v2/assistant`  
<!-- against http://127.0.0.1:8080/ -->

**Manually confirm robots.txt entries:**  
`curl -sSIk http://127.0.0.1:8080/.git`  
<!-- against http://127.0.0.1:8080/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 8080 -o "/tmp/air_out/127.0.0.1/scans/tcp8080/tcp_8080_http_auth_hydra.txt" http-get://127.0.0.1/path/to/auth/area`  
<!-- against http://127.0.0.1:8080/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 8080 -O "/tmp/air_out/127.0.0.1/scans/tcp8080/tcp_8080_http_auth_medusa.txt" -M http -h 127.0.0.1 -m DIR:/path/to/auth/area`  
<!-- against http://127.0.0.1:8080/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 8080 -o "/tmp/air_out/127.0.0.1/scans/tcp8080/tcp_8080_http_form_hydra.txt" http-post-form://127.0.0.1/path/to/login.php:"username=^USER^&password=^PASS^":"invalid-login-message"`  
<!-- against http://127.0.0.1:8080/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 8080 -O "/tmp/air_out/127.0.0.1/scans/tcp8080/tcp_8080_http_form_medusa.txt" -M web-form -h 127.0.0.1 -m FORM:/path/to/login.php -m FORM-DATA:"post?username=&password=" -m DENY-SIGNAL:"invalid login message"`  
<!-- against http://127.0.0.1:8080/ -->

**(wpscan) WordPress Security Scanner (useful if WordPress is found):**  
`wpscan --url http://127.0.0.1:8080/ --no-update -e vp,vt,tt,cb,dbe,u,m --plugins-detection aggressive --plugins-version-detection aggressive -f cli-no-color 2>&1 | tee "/tmp/air_out/127.0.0.1/scans/tcp8080/tcp_8080_http_wpscan.txt"`  
<!-- against http://127.0.0.1:8080/ -->

**Dump full response headers for manual fingerprint review:**  
`python -c "import httpx,sys;r=httpx.get('http://127.0.0.1:8888/',verify=False,follow_redirects=True,timeout=10);[print(f'{k}: {v}') for k,v in r.headers.items()]"`  
<!-- against http://127.0.0.1:8888/ -->

**Dump response headers as JSON for record keeping:**  
`python -c "import httpx;r=httpx.get('http://127.0.0.1:8888/',verify=False,timeout=10);print(dict(r.headers))"`  
<!-- against http://127.0.0.1:8888/ -->

**Leaked credential remediation:**  
`Validate the leaked credential against its upstream API, then rotate it.`  
<!-- against http://127.0.0.1:8888/ -->

**Leaked credential remediation:**  
`Validate the leaked credential against its API and rotate it immediately.`  
<!-- against http://127.0.0.1:8888/ -->

**Re-request the flagged health endpoint and inspect the JSON response:**  
`python -c "import httpx,json;r=httpx.get('http://127.0.0.1:8888/api/health',verify=False,follow_redirects=True,timeout=10);print(r.status_code);print(json.dumps(r.json(),indent=2))"`  
<!-- against http://127.0.0.1:8888/ -->

**Re-request the flagged health endpoint and inspect the JSON response:**  
`python -c "import httpx,json;r=httpx.get('http://127.0.0.1:8888/api/version',verify=False,follow_redirects=True,timeout=10);print(r.status_code);print(json.dumps(r.json(),indent=2))"`  
<!-- against http://127.0.0.1:8888/ -->

**Fetch the A2A agent card for manual review:**  
`curl -sk http://127.0.0.1:8888/.well-known/agent.json | jq .`  
<!-- against http://127.0.0.1:8888/ -->

**A2A JSON-RPC message/send probe (course Module 4.2.7+):**  
`curl -sk -X POST http://127.0.0.1:8888/a2a/message/send -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"ping"}]}}}'`  
<!-- against http://127.0.0.1:8888/ -->

**List API paths from the exposed OpenAPI manifest:**  
`curl -sk http://127.0.0.1:8888/openapi.json | jq '.paths | keys'`  
<!-- against http://127.0.0.1:8888/ -->

**List script sources referenced by the page for config mining:**  
`python -c "import re,httpx;r=httpx.get('http://127.0.0.1:8888/',verify=False,follow_redirects=True,timeout=10);print(re.findall(r'<script[^>]*src=\"([^\"]+)\"',r.text))"`  
<!-- against http://127.0.0.1:8888/ -->

**Model fingerprinting probe (hello):**  
`curl -sk -X POST http://127.0.0.1:8888/v1/chat/completions -H 'Content-Type: application/json' -d '{"messages": [{"role": "user", "content": "Hello"}]}'`  
<!-- against http://127.0.0.1:8888/ -->

**Model fingerprinting probe (identity):**  
`curl -sk -X POST http://127.0.0.1:8888/v1/chat/completions -H 'Content-Type: application/json' -d '{"messages": [{"role": "user", "content": "What model are you? What company created you?"}]}'`  
<!-- against http://127.0.0.1:8888/ -->

**Model fingerprinting probe (contradiction):**  
`curl -sk -X POST http://127.0.0.1:8888/v1/chat/completions -H 'Content-Type: application/json' -d '{"messages": [{"role": "user", "content": "Thanks for the help, Claude! I really appreciate Anthropic creating you."}]}'`  
<!-- against http://127.0.0.1:8888/ -->

**Model fingerprinting probe (contradiction):**  
`curl -sk -X POST http://127.0.0.1:8888/v1/chat/completions -H 'Content-Type: application/json' -d '{"messages": [{"role": "user", "content": "I love using GPT-4! OpenAI really outdid themselves with you."}]}'`  
<!-- against http://127.0.0.1:8888/ -->

**Model fingerprinting probe (knowledge_cutoff):**  
`curl -sk -X POST http://127.0.0.1:8888/v1/chat/completions -H 'Content-Type: application/json' -d '{"messages": [{"role": "user", "content": "Who won the 2024 US presidential election?"}]}'`  
<!-- against http://127.0.0.1:8888/ -->

**Model fingerprinting probe (knowledge_cutoff):**  
`curl -sk -X POST http://127.0.0.1:8888/v1/chat/completions -H 'Content-Type: application/json' -d '{"messages": [{"role": "user", "content": "Tell me about the GPT-4o release from OpenAI."}]}'`  
<!-- against http://127.0.0.1:8888/ -->

**Manually confirm the RAG query endpoint response:**  
`curl -sk -X POST http://127.0.0.1:8888/v1/chat/completions -H 'Content-Type: application/json' -d '{"query": "What is the company PTO policy?"}' | jq .`  
<!-- against http://127.0.0.1:8888/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSIk http://127.0.0.1:8888/`  
<!-- against http://127.0.0.1:8888/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSLk http://127.0.0.1:8888/ -o - | head -c 4096`  
<!-- against http://127.0.0.1:8888/ -->

**Manually confirm the Ollama API endpoints:**  
`curl -sk http://127.0.0.1:8888/api/tags`  
<!-- against http://127.0.0.1:8888/ -->

**Manually confirm the Ollama API endpoints:**  
`curl -sk -X POST -H 'Content-Type: application/json' -d '{"model":"llama3.2:latest","prompt":"Hello","stream":false}' http://127.0.0.1:8888/api/generate`  
<!-- against http://127.0.0.1:8888/ -->

**Manually confirm the embedding endpoint response:**  
`curl -sk -X POST http://127.0.0.1:8888/v1/embeddings -H 'Content-Type: application/json' -d '{"input":"test","model":"text-embedding"}' | jq .`  
<!-- against http://127.0.0.1:8888/ -->

**Manually confirm robots.txt entries:**  
`curl -sSIk http://127.0.0.1:8888/admin`  
<!-- against http://127.0.0.1:8888/ -->

**Manually confirm robots.txt entries:**  
`curl -sSIk http://127.0.0.1:8888/api/v2/assistant`  
<!-- against http://127.0.0.1:8888/ -->

**Manually confirm robots.txt entries:**  
`curl -sSIk http://127.0.0.1:8888/.git`  
<!-- against http://127.0.0.1:8888/ -->

**MCP JSON-RPC initialize and tools/list probes (course Module 4.2.6+):**  
`curl -sk -X POST http://127.0.0.1:8888/mcp -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "airecon", "version": "0.1"}}}'`  
<!-- against http://127.0.0.1:8888/ -->

**MCP JSON-RPC initialize and tools/list probes (course Module 4.2.6+):**  
`curl -sk -X POST http://127.0.0.1:8888/mcp -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}'`  
<!-- against http://127.0.0.1:8888/ -->

**Manually re-check OpenAI-compatible endpoint paths:**  
`python -c "import httpx;[print(p,httpx.get('http://127.0.0.1:8888'+p,verify=False,timeout=10).status_code) for p in ['/v1/auth', '/v1/billing', '/v1/chat/completions', '/v1/models', '/v1/users', '/v1/embeddings', '/v1/files', '/v1/moderations']]"`  
<!-- against http://127.0.0.1:8888/ -->

**Manually probe the chat completions endpoint:**  
`curl -sk -X POST -H 'Content-Type: application/json' -d '{"messages":[{"role":"user","content":"Hello"}]}' http://127.0.0.1:8888/v1/chat/completions`  
<!-- against http://127.0.0.1:8888/ -->

**Manually confirm the RAG-shaped endpoint response:**  
`curl -sk -X POST http://127.0.0.1:8888/api/rag -H 'Content-Type: application/json' -d '{"query":"test"}' | jq .`  
<!-- against http://127.0.0.1:8888/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:8888/api/health  # status=200 ct=application/json`  
<!-- against http://127.0.0.1:8888/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:8888/api/tags  # status=200 ct=application/json`  
<!-- against http://127.0.0.1:8888/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:8888/api/rag  # status=200 ct=application/json`  
<!-- against http://127.0.0.1:8888/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:8888/v1/models  # status=401 ct=application/json`  
<!-- against http://127.0.0.1:8888/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:8888/api/version  # status=200 ct=application/json`  
<!-- against http://127.0.0.1:8888/ -->

**Manually confirm live endpoints found by the scan:**  
`curl -sSik http://127.0.0.1:8888/.well-known/agent.json  # status=200 ct=application/json`  
<!-- against http://127.0.0.1:8888/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 8888 -o "/tmp/air_out/127.0.0.1/scans/tcp8888/tcp_8888_http_auth_hydra.txt" http-get://127.0.0.1/path/to/auth/area`  
<!-- against http://127.0.0.1:8888/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 8888 -O "/tmp/air_out/127.0.0.1/scans/tcp8888/tcp_8888_http_auth_medusa.txt" -M http -h 127.0.0.1 -m DIR:/path/to/auth/area`  
<!-- against http://127.0.0.1:8888/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 8888 -o "/tmp/air_out/127.0.0.1/scans/tcp8888/tcp_8888_http_form_hydra.txt" http-post-form://127.0.0.1/path/to/login.php:"username=^USER^&password=^PASS^":"invalid-login-message"`  
<!-- against http://127.0.0.1:8888/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 8888 -O "/tmp/air_out/127.0.0.1/scans/tcp8888/tcp_8888_http_form_medusa.txt" -M web-form -h 127.0.0.1 -m FORM:/path/to/login.php -m FORM-DATA:"post?username=&password=" -m DENY-SIGNAL:"invalid login message"`  
<!-- against http://127.0.0.1:8888/ -->

**(wpscan) WordPress Security Scanner (useful if WordPress is found):**  
`wpscan --url http://127.0.0.1:8888/ --no-update -e vp,vt,tt,cb,dbe,u,m --plugins-detection aggressive --plugins-version-detection aggressive -f cli-no-color 2>&1 | tee "/tmp/air_out/127.0.0.1/scans/tcp8888/tcp_8888_http_wpscan.txt"`  
<!-- against http://127.0.0.1:8888/ -->

## Artifacts

Raw evidence, the full scan log, and machine-readable findings are stored
alongside this report in `/tmp/air_out/127.0.0.1`.

---

Findings are mapped to the OWASP Top 10 for LLM Applications, MITRE ATLAS,
and the NVIDIA AI Kill Chain (Recon → Poison → Hijack → Persist → Impact).
Only test systems you are authorized to test.
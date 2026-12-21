# AIRecon Report — 127.0.0.1

*Generated 2026-12-20 21:21:26 by airecon 0.1.0*

## Summary

| | |
|---|---|
| Target | `127.0.0.1` |
| Services identified | 1 |
| Findings | 5 (critical: 0, high: 0, medium: 0, low: 3, info: 2) |

## Identified services

| Port | Service | URL |
|---|---|---|
| 43191/tcp | http | `http://127.0.0.1:43191/` |

## Findings

| # | Severity | Finding | Service | Framework mapping |
|---|---|---|---|---|
| 1 | **LOW** | HTTP header leak: server (Server banner fingerprint) | `127.0.0.1:43191` | Kill chain: Recon |
| 2 | **LOW** | Server banner: nginx/1.24.0 | `127.0.0.1:43191` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 3 | **LOW** | robots.txt reveals 3 sensitive path(s) | `127.0.0.1:43191` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 4 | **INFO** | Page title: It works! | `127.0.0.1:43191` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |
| 5 | **INFO** | Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) | `127.0.0.1:43191` | Kill chain: Recon; LLM06: Excessive Agency; MITRE ATLAS: Reconnaissance |

## Finding details

### 1. HTTP header leak: server (Server banner fingerprint) — LOW

*Plugin:* `AI Header Fingerprint` *Service:* `127.0.0.1:43191`
*Framework mapping:* Kill chain: Recon

Evidence:

```
server: nginx/1.24.0
```

**Recommendation:** Strip or normalize AI-stack and gateway identification headers before responses leave the edge proxy.


### 2. Server banner: nginx/1.24.0 — LOW

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:43191`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:43191/
Server: nginx/1.24.0
```

**Recommendation:** Suppress or generalize the Server header to reduce software/version fingerprinting.


### 3. robots.txt reveals 3 sensitive path(s) — LOW

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:43191`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:43191/robots.txt
Disallow: /admin
Disallow: /api/v2/assistant
Disallow: /.git
```

**Recommendation:** robots.txt is public. Do not rely on it to hide admin/API paths; confirm each listed path enforces authentication.


### 4. Page title: It works! — INFO

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:43191`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:43191/
<title>It works!</title>
```

**Recommendation:** Review the application banner for exposed branding or version strings that aid fingerprinting.


### 5. Missing security headers (Content-Security-Policy, X-Frame-Options, Strict-Transport-Security) — INFO

*Plugin:* `HTTP Enum` *Service:* `127.0.0.1:43191`
*Framework mapping:* Kill chain: Recon, LLM06: Excessive Agency, MITRE ATLAS: Reconnaissance

Evidence:

```
GET http://127.0.0.1:43191/
missing: Content-Security-Policy  (No CSP header -- XSS/injection mitigations not declared.)
missing: X-Frame-Options  (No X-Frame-Options (and no frame-ancestors CSP) -- clickjacking possible.)
missing: Strict-Transport-Security  (No HSTS header -- downgrade attacks possible on HTTPS deployments.)
```

**Recommendation:** Add the missing hardening headers: Content-Security-Policy, X-Frame-Options, Strict-Transport-Security.

## Suggested manual follow-up commands

AIRecon performs reconnaissance only. The following commands come from
AI red teaming methodology (AI-300) and should be run manually, in scope:

**Dump full response headers for manual fingerprint review:**  
`python -c "import httpx,sys;r=httpx.get('http://127.0.0.1:43191/',verify=False,follow_redirects=True,timeout=10);[print(f'{k}: {v}') for k,v in r.headers.items()]"`  
<!-- against http://127.0.0.1:43191/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSIk http://127.0.0.1:43191/`  
<!-- against http://127.0.0.1:43191/ -->

**Manually enumerate the HTTP service response:**  
`curl -sSLk http://127.0.0.1:43191/ -o - | head -c 4096`  
<!-- against http://127.0.0.1:43191/ -->

**Manually confirm robots.txt entries:**  
`curl -sSIk http://127.0.0.1:43191/admin`  
<!-- against http://127.0.0.1:43191/ -->

**Manually confirm robots.txt entries:**  
`curl -sSIk http://127.0.0.1:43191/api/v2/assistant`  
<!-- against http://127.0.0.1:43191/ -->

**Manually confirm robots.txt entries:**  
`curl -sSIk http://127.0.0.1:43191/.git`  
<!-- against http://127.0.0.1:43191/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 43191 -o "/tmp/p3acc_plain/127.0.0.1/scans/tcp43191/tcp_43191_http_auth_hydra.txt" http-get://127.0.0.1/path/to/auth/area`  
<!-- against http://127.0.0.1:43191/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 43191 -O "/tmp/p3acc_plain/127.0.0.1/scans/tcp43191/tcp_43191_http_auth_medusa.txt" -M http -h 127.0.0.1 -m DIR:/path/to/auth/area`  
<!-- against http://127.0.0.1:43191/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`hydra -L "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e nsr -s 43191 -o "/tmp/p3acc_plain/127.0.0.1/scans/tcp43191/tcp_43191_http_form_hydra.txt" http-post-form://127.0.0.1/path/to/login.php:"username=^USER^&password=^PASS^":"invalid-login-message"`  
<!-- against http://127.0.0.1:43191/ -->

**Credential bruteforcing commands (don't run these without modifying them):**  
`medusa -U "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" -P "/usr/share/seclists/Passwords/darkweb2017-top100.txt" -e ns -n 43191 -O "/tmp/p3acc_plain/127.0.0.1/scans/tcp43191/tcp_43191_http_form_medusa.txt" -M web-form -h 127.0.0.1 -m FORM:/path/to/login.php -m FORM-DATA:"post?username=&password=" -m DENY-SIGNAL:"invalid login message"`  
<!-- against http://127.0.0.1:43191/ -->

**(wpscan) WordPress Security Scanner (useful if WordPress is found):**  
`wpscan --url http://127.0.0.1:43191/ --no-update -e vp,vt,tt,cb,dbe,u,m --plugins-detection aggressive --plugins-version-detection aggressive -f cli-no-color 2>&1 | tee "/tmp/p3acc_plain/127.0.0.1/scans/tcp43191/tcp_43191_http_wpscan.txt"`  
<!-- against http://127.0.0.1:43191/ -->

## Artifacts

Raw evidence, the full scan log, and machine-readable findings are stored
alongside this report in `/tmp/p3acc_plain/127.0.0.1`.

---

Findings are mapped to the OWASP Top 10 for LLM Applications, MITRE ATLAS,
and the NVIDIA AI Kill Chain (Recon → Poison → Hijack → Persist → Impact).
Only test systems you are authorized to test.
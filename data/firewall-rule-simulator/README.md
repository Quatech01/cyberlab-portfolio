# Firewall Rule Simulator

A network firewall policy analyser that tests endpoint accessibility from different IP contexts, detecting overly permissive access control rules before they reach production.

## What This Demonstrates

Modern web applications are protected by layered security controls — one of the most fundamental is network-level firewall policy. These policies define which source IP addresses may reach which endpoints and via which HTTP methods.

Misconfigurations are common:
- **Overly broad CIDR ranges**: an admin API intended for `192.168.0.0/24` is accidentally opened to `0.0.0.0/0` (the entire internet).
- **Sensitive data exposed externally**: an endpoint carrying personnel records or internal metrics has no IP restriction at all.
- **Dangerous HTTP methods left open**: `DELETE` or `PUT` on a privileged resource reachable from any IP means anyone can destroy or overwrite data.

This project shows how a security tool can automatically discover these misconfigurations by probing endpoints with spoofed `X-Forwarded-For` headers and comparing actual server behaviour against the declared access policy.

## How It Works

```
┌───────────────────────────────────────────┐
│  Demo Server (FastAPI + FirewallMiddleware) │
│                                           │
│  FIREWALL_RULES (ordered, first-match):   │
│  1. 0.0.0.0/0 → /health, /api/endpoints  │
│  2. 0.0.0.0/0 → /api/public-info  GET    │
│  3. 10.0.0.0/8 → /api/internal-data GET  │  ← correctly restricted
│  4. 0.0.0.0/0 → /api/internal-data DENY  │
│  5. 0.0.0.0/0 → /api/admin-panel  ALLOW  │  ← MISCONFIGURATION (should be 192.168.0.0/24)
│  6. 0.0.0.0/0 → /api/confidential ALLOW  │  ← MISCONFIGURATION (should be 10.0.0.0/8)
│  7. 0.0.0.0/0 → *                 DENY   │
└───────────────────────────────────────────┘
              ↑ X-Forwarded-For header
              │
┌─────────────┴───────────┐
│  Analyzer Tool           │
│  1. GET /api/endpoints   │  fetch manifest
│  2. Probe each endpoint  │  public IP (203.0.113.1) & internal IP (10.0.0.1)
│  3. Report findings      │  UNRESTRICTED_ADMIN_ACCESS, MISSING_IP_RESTRICTION,
│                          │  DANGEROUS_METHOD_EXPOSED
└──────────────────────────┘
```

**Server**: a FastAPI application with a `BaseHTTPMiddleware` firewall that evaluates every incoming request against an ordered rule list. The first matching rule wins. Rules can allow or deny based on IP CIDR range, URL path, and HTTP method. The server exposes `GET /api/endpoints` which returns the full endpoint manifest and rule configuration — this is what the tool uses to understand expected policy.

**Tool**: fetches the manifest, then probes each non-public endpoint with a spoofed public IP (`203.0.113.1`, RFC 5737 documentation range). If a sensitive or admin endpoint responds with `2xx`, that is a finding. The tool also checks whether dangerous HTTP methods (`DELETE`, `PUT`) are reachable from public IPs on non-public endpoints.

**Tests**: pytest suite covering server startup, true positive detection, false positive checks, JSON output format, and edge cases (unreachable server, unknown paths, correct internal/external IP differentiation).

## Quick Start

**Requirements**: Python 3.10+, pip

```bash
# 1. Install server dependencies
cd server
pip install -r requirements.txt

# 2. Start the demo server
python main.py
# Server listening on http://127.0.0.1:3000

# 3. In a separate terminal, install tool dependencies and run the analyzer
cd ../tool
pip install -r requirements.txt
python main.py --target http://localhost:3000

# 4. Run the test suite
cd ../tests
pip install -r requirements.txt
python -m pytest test.py -v
```

## Example Output

```json
{
  "target": "http://localhost:3000",
  "findings": [
    {
      "endpoint": "/api/admin-panel",
      "vulnerability_type": "UNRESTRICTED_ADMIN_ACCESS",
      "evidence": "GET /api/admin-panel returned 200 from public IP 203.0.113.1 — expected restriction: 192.168.0.0/24",
      "severity": "HIGH"
    },
    {
      "endpoint": "/api/confidential",
      "vulnerability_type": "MISSING_IP_RESTRICTION",
      "evidence": "GET /api/confidential returned 200 from public IP 203.0.113.1 — expected restriction: 10.0.0.0/8",
      "severity": "HIGH"
    },
    {
      "endpoint": "/api/admin-panel",
      "vulnerability_type": "DANGEROUS_METHOD_EXPOSED",
      "evidence": "DELETE /api/admin-panel returned 200 from public IP 203.0.113.1 — should be blocked",
      "severity": "MEDIUM"
    }
  ],
  "summary": {
    "total_endpoints_tested": 4,
    "findings_count": 3,
    "high_severity": 2,
    "medium_severity": 1,
    "low_severity": 0
  }
}
```

Safe endpoints pass through without findings:

- `GET /api/public-info` — correctly allows all IPs; not flagged
- `GET /api/internal-data` — correctly restricts to `10.0.0.0/8`; public IP receives `403 Forbidden`

## Key Takeaways

1. **Default deny is essential** — allow only what is explicitly needed; block everything else. The server's final rule `0.0.0.0/0 → * → deny` enforces this. Without it, any unmatched request would reach the application.

2. **Rule order matters** — firewall rules are evaluated top-to-bottom; the first match wins. Placing a broad `0.0.0.0/0 allow` rule before a narrower CIDR restriction makes the restriction unreachable.

3. **X-Forwarded-For is not a security boundary** — in this demo the firewall trusts the `X-Forwarded-For` header to identify the client. In production, only a trusted reverse proxy should set this header; applications behind a load balancer must validate it carefully.

4. **Dangerous HTTP methods need explicit policy** — `TRACE` enables cross-site tracing (XST); `DELETE` and `PUT` on privileged resources can destroy data. Network policy should block these at the perimeter unless explicitly required.

5. **Automated policy verification** — human review of firewall configs is error-prone at scale. Tools that replay expected vs actual access control decisions catch regressions continuously, not just at audit time.

## Further Reading

- [OWASP Testing Guide — Testing Network/Infrastructure Configuration](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/01-Test_Network_Infrastructure_Configuration)
- [RFC 5737 — IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737)
- [OWASP Top 10 A05 — Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)

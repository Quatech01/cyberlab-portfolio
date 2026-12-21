"""
Firewall Rule Analyzer — inspects endpoint accessibility from different IP contexts.

Fetches the endpoint manifest from /api/endpoints, then probes each endpoint
using spoofed X-Forwarded-For headers to simulate public, internal, and admin
source IPs. Reports misconfigurations where:

  UNRESTRICTED_ADMIN_ACCESS  — admin endpoint reachable from public internet
  MISSING_IP_RESTRICTION     — internal/sensitive endpoint reachable from public IP
  DANGEROUS_METHOD_EXPOSED   — DELETE or PUT reachable from public IP on a
                                non-public endpoint

Usage:
  python main.py --target http://localhost:3000

Output: JSON to stdout, human-readable summary to stderr.
"""
import argparse
import json
import sys

import httpx

# RFC 5737 TEST-NET-3 — safe documentation range, never assigned to real hosts
PUBLIC_TEST_IP = "203.0.113.1"
INTERNAL_TEST_IP = "10.0.0.1"
DANGEROUS_METHODS = ["DELETE", "PUT"]


def _probe(client: httpx.Client, base_url: str, path: str, method: str, ip: str) -> dict:
    """Send a request with a spoofed client IP via X-Forwarded-For."""
    try:
        resp = client.request(
            method,
            f"{base_url}{path}",
            headers={"X-Forwarded-For": ip},
            timeout=5.0,
        )
        return {"status_code": resp.status_code, "allowed": resp.status_code not in (401, 403)}
    except httpx.RequestError:
        return {"status_code": None, "allowed": False}


def _analyze_endpoint(client: httpx.Client, base_url: str, ep: dict) -> list:
    findings = []
    path = ep["path"]
    sensitivity = ep.get("sensitivity", "public")
    expected_cidr = ep.get("expected_cidr", "0.0.0.0/0")
    methods = ep.get("methods", ["GET"])

    # Check public IP access on non-public, non-universal endpoints
    if sensitivity in ("internal", "admin") and expected_cidr != "0.0.0.0/0":
        result = _probe(client, base_url, path, "GET", PUBLIC_TEST_IP)
        if result["allowed"]:
            vuln_type = (
                "UNRESTRICTED_ADMIN_ACCESS" if sensitivity == "admin"
                else "MISSING_IP_RESTRICTION"
            )
            findings.append({
                "endpoint": path,
                "vulnerability_type": vuln_type,
                "evidence": (
                    f"GET {path} returned {result['status_code']} from public IP "
                    f"{PUBLIC_TEST_IP} — expected restriction: {expected_cidr}"
                ),
                "severity": "HIGH",
            })

    # Check dangerous HTTP methods accessible from public IPs
    if sensitivity != "public":
        for method in DANGEROUS_METHODS:
            if method in [m.upper() for m in methods]:
                result = _probe(client, base_url, path, method, PUBLIC_TEST_IP)
                if result["allowed"]:
                    findings.append({
                        "endpoint": path,
                        "vulnerability_type": "DANGEROUS_METHOD_EXPOSED",
                        "evidence": (
                            f"{method} {path} returned {result['status_code']} "
                            f"from public IP {PUBLIC_TEST_IP} — should be blocked"
                        ),
                        "severity": "MEDIUM",
                    })

    return findings


def run_analysis(target: str) -> dict:
    findings = []

    with httpx.Client(timeout=10.0) as client:
        # Fetch endpoint manifest
        try:
            resp = client.get(f"{target}/api/endpoints", timeout=5.0)
            resp.raise_for_status()
            data = resp.json()
        except (httpx.RequestError, httpx.HTTPStatusError, ValueError):
            return {
                "target": target,
                "findings": [],
                "summary": {"error": "Server unreachable or returned an invalid response"},
            }

        endpoints = data.get("endpoints", [])
        tested = 0

        for ep in endpoints:
            findings.extend(_analyze_endpoint(client, target, ep))
            tested += 1

    summary = {
        "total_endpoints_tested": tested,
        "findings_count": len(findings),
        "high_severity": sum(1 for f in findings if f["severity"] == "HIGH"),
        "medium_severity": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        "low_severity": sum(1 for f in findings if f["severity"] == "LOW"),
    }

    return {"target": target, "findings": findings, "summary": summary}


def main():
    parser = argparse.ArgumentParser(description="Firewall rule configuration analyzer")
    parser.add_argument(
        "--target",
        default="http://localhost:3000",
        help="Base URL of the target server (default: http://localhost:3000)",
    )
    args = parser.parse_args()

    print(f"[*] Analyzing firewall rules at {args.target}", file=sys.stderr)

    result = run_analysis(args.target)
    findings = result.get("findings", [])
    summary = result.get("summary", {})

    if "error" in summary:
        print(f"[!] {summary['error']}", file=sys.stderr)
    else:
        print(
            f"[*] Endpoints tested : {summary['total_endpoints_tested']}",
            file=sys.stderr,
        )
        print(
            f"[*] Findings         : {summary['findings_count']} "
            f"({summary['high_severity']} HIGH, "
            f"{summary['medium_severity']} MEDIUM, "
            f"{summary['low_severity']} LOW)",
            file=sys.stderr,
        )
        for f in findings:
            print(
                f"[!] {f['severity']:<6} | {f['vulnerability_type']:<30} | {f['endpoint']}",
                file=sys.stderr,
            )

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

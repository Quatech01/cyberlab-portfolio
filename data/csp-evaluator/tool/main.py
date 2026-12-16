"""
CSP Evaluator — parses Content-Security-Policy headers and reports
unsafe directives, missing restrictions, and wildcard sources.

Usage:
    python main.py --target http://localhost:3000
"""

import argparse
import json
import sys
from typing import Optional
import httpx

DEFAULT_PATHS = [
    "/",
    "/health",
    "/vulnerable",
    "/weak",
    "/moderate",
    "/strict",
    "/api",
    "/login",
    "/admin",
    "/app",
    "/dashboard",
    "/index",
]


def parse_csp(header: str) -> dict[str, list[str]]:
    """Return a dict mapping directive name → list of source values."""
    directives: dict[str, list[str]] = {}
    for part in header.split(";"):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        if tokens:
            directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return directives


def _effective_src(directives: dict[str, list[str]], directive: str) -> list[str]:
    """Return the effective source list for *directive*, falling back to default-src."""
    return directives.get(directive, directives.get("default-src", []))


def evaluate_csp(csp_header: Optional[str], url: str) -> list[dict]:
    findings: list[dict] = []

    if csp_header is None:
        findings.append({
            "endpoint": url,
            "vulnerability_type": "missing_csp",
            "evidence": "No Content-Security-Policy header present",
            "severity": "HIGH",
        })
        return findings

    directives = parse_csp(csp_header)

    script_src = _effective_src(directives, "script-src")
    style_src = _effective_src(directives, "style-src")
    object_src = _effective_src(directives, "object-src")

    # unsafe-inline in script execution context
    if "'unsafe-inline'" in script_src:
        findings.append({
            "endpoint": url,
            "vulnerability_type": "unsafe_inline_script",
            "evidence": f"script-src contains 'unsafe-inline' — allows inline script execution: {csp_header}",
            "severity": "HIGH",
        })

    # unsafe-eval allows eval() / Function() / setTimeout(string)
    if "'unsafe-eval'" in script_src:
        findings.append({
            "endpoint": url,
            "vulnerability_type": "unsafe_eval_script",
            "evidence": f"script-src contains 'unsafe-eval' — allows eval() and similar sinks: {csp_header}",
            "severity": "HIGH",
        })

    # wildcard * in any directive
    all_values: list[str] = []
    for vals in directives.values():
        all_values.extend(vals)
    if "*" in all_values:
        findings.append({
            "endpoint": url,
            "vulnerability_type": "wildcard_source",
            "evidence": f"CSP contains wildcard '*' allowing resources from any origin: {csp_header}",
            "severity": "HIGH",
        })

    # object-src should be 'none' to block plugin execution
    if "'none'" not in object_src:
        findings.append({
            "endpoint": url,
            "vulnerability_type": "unrestricted_object_src",
            "evidence": "object-src is not restricted to 'none' — plugins (Flash, Java) may execute",
            "severity": "MEDIUM",
        })

    # unsafe-inline in style-src enables CSS injection for data exfiltration
    if "'unsafe-inline'" in style_src:
        findings.append({
            "endpoint": url,
            "vulnerability_type": "unsafe_inline_style",
            "evidence": f"style-src contains 'unsafe-inline' — enables CSS-based data exfiltration: {csp_header}",
            "severity": "MEDIUM",
        })

    # missing base-uri allows attackers to inject a <base> tag and hijack relative URLs
    if "base-uri" not in directives:
        findings.append({
            "endpoint": url,
            "vulnerability_type": "missing_base_uri",
            "evidence": "base-uri directive absent — <base> tag injection can hijack relative-URL navigation",
            "severity": "MEDIUM",
        })

    return findings


def scan(target: str) -> dict:
    findings: list[dict] = []
    probed = 0
    html_endpoints = 0

    with httpx.Client(timeout=5.0) as client:
        for path in DEFAULT_PATHS:
            url = target.rstrip("/") + path
            try:
                r = client.get(url, follow_redirects=False)
            except (httpx.ConnectError, httpx.TimeoutException, httpx.RequestError):
                continue

            if r.status_code not in (200, 201):
                continue

            content_type = r.headers.get("content-type", "")
            if "text/html" not in content_type:
                continue

            html_endpoints += 1
            probed += 1
            csp = r.headers.get("content-security-policy")
            findings.extend(evaluate_csp(csp, url))

    severities = [f["severity"] for f in findings]
    result = {
        "target": target,
        "findings": findings,
        "summary": {
            "html_endpoints_checked": html_endpoints,
            "total_findings": len(findings),
            "high": severities.count("HIGH"),
            "medium": severities.count("MEDIUM"),
            "low": severities.count("LOW"),
        },
    }
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="CSP Evaluator")
    parser.add_argument(
        "--target",
        default="http://localhost:3000",
        help="Base URL of the target server",
    )
    args = parser.parse_args()

    try:
        result = scan(args.target)
    except Exception as exc:
        result = {
            "target": args.target,
            "findings": [],
            "summary": {
                "html_endpoints_checked": 0,
                "total_findings": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "error": str(exc),
            },
        }

    print(json.dumps(result, indent=2))

    high = result["summary"]["high"]
    total = result["summary"]["total_findings"]
    print(
        f"\n[CSP Evaluator] {args.target} — "
        f"{total} finding(s): {high} HIGH",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()

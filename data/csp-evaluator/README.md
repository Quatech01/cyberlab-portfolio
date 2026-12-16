# CSP Evaluator

A Python tool that fetches Content-Security-Policy headers from web endpoints, parses every directive, and reports dangerous configurations — missing policies, `unsafe-inline`, `unsafe-eval`, wildcard sources, and absent hardening directives.

## What This Demonstrates

**Content Security Policy (CSP)** is an HTTP response header that tells browsers which sources are trusted for scripts, styles, images, and other resources. A well-crafted CSP is one of the most effective defences against Cross-Site Scripting (XSS), clickjacking, and data-injection attacks.

A misconfigured CSP — or no CSP at all — leaves every visitor exposed. This project shows:

- Why `'unsafe-inline'` in `script-src` completely negates XSS protection
- Why `'unsafe-eval'` enables code-execution sinks like `eval()` and `new Function()`
- Why a wildcard `*` as a source origin defeats the entire policy
- Why `object-src 'none'` is required to block legacy plugin execution
- Why `base-uri 'self'` closes a base-tag injection vector
- How to grade a policy from fully absent (critical) to fully hardened (clean)

## How It Works

```
server/main.py          FastAPI demo server — four HTML pages at different
                        CSP strictness levels: /vulnerable (no CSP), /weak
                        (wildcards + unsafe directives), /moderate (partial
                        hardening), /strict (fully hardened, no findings)

tool/main.py            Probes a list of paths on the target, skips non-HTML
                        and non-200 responses, parses each CSP header, and
                        evaluates seven rule checks. Outputs structured JSON
                        to stdout and a human summary to stderr.

tests/test.py           26 pytest tests covering server health, true-positive
                        detection, false-positive avoidance on /strict, output
                        format validation, and unreachable-server edge cases.
```

## Quick Start

```bash
# Install dependencies
cd server  && pip install -r requirements.txt
cd ../tool && pip install -r requirements.txt

# Start the demo server (separate terminal)
cd server
python main.py

# Run the evaluator
cd ../tool
python main.py --target http://localhost:3000

# Run the tests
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
      "endpoint": "http://localhost:3000/vulnerable",
      "vulnerability_type": "missing_csp",
      "evidence": "No Content-Security-Policy header present",
      "severity": "HIGH"
    },
    {
      "endpoint": "http://localhost:3000/weak",
      "vulnerability_type": "unsafe_inline_script",
      "evidence": "script-src contains 'unsafe-inline' — allows inline script execution: ...",
      "severity": "HIGH"
    },
    {
      "endpoint": "http://localhost:3000/weak",
      "vulnerability_type": "unsafe_eval_script",
      "evidence": "script-src contains 'unsafe-eval' — allows eval() and similar sinks: ...",
      "severity": "HIGH"
    },
    {
      "endpoint": "http://localhost:3000/weak",
      "vulnerability_type": "wildcard_source",
      "evidence": "CSP contains wildcard '*' allowing resources from any origin: ...",
      "severity": "HIGH"
    },
    {
      "endpoint": "http://localhost:3000/moderate",
      "vulnerability_type": "unsafe_inline_style",
      "evidence": "style-src contains 'unsafe-inline' — enables CSS-based data exfiltration: ...",
      "severity": "MEDIUM"
    },
    {
      "endpoint": "http://localhost:3000/moderate",
      "vulnerability_type": "unrestricted_object_src",
      "evidence": "object-src is not restricted to 'none' — plugins may execute",
      "severity": "MEDIUM"
    },
    {
      "endpoint": "http://localhost:3000/moderate",
      "vulnerability_type": "missing_base_uri",
      "evidence": "base-uri directive absent — <base> tag injection can hijack relative-URL navigation",
      "severity": "MEDIUM"
    }
  ],
  "summary": {
    "html_endpoints_checked": 4,
    "total_findings": 7,
    "high": 4,
    "medium": 3,
    "low": 0
  }
}
```

## Key Takeaways

1. **A missing CSP is a HIGH-severity finding.** Without any policy, the browser trusts all inline scripts and all external origins by default.

2. **`'unsafe-inline'` in `script-src` is equivalent to no XSS protection.** An attacker who can inject any HTML can run arbitrary JavaScript.

3. **Wildcard `*` as a source lets attackers load scripts from attacker-controlled domains.** Even with HTTPS, this negates the policy entirely.

4. **`object-src 'none'` is required.** Browsers still support Flash-era plugin execution via `<object>` and `<embed>` unless explicitly blocked.

5. **`base-uri 'self'` closes a subtle injection vector.** Without it, an attacker who can inject a `<base href="https://evil.com">` tag hijacks every relative URL on the page.

6. **`'unsafe-inline'` in `style-src` enables CSS exfiltration.** Attackers can use attribute selectors and `url()` to leak sensitive page content character-by-character.

## Further Reading

- [MDN — Content Security Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP)
- [OWASP — Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
- [CSP Evaluator by Google](https://csp-evaluator.withgoogle.com/)

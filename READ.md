# 🛡️ AppSec Header & Posture Auditor

A lightweight, zero-dependency Node.js CLI and CI/CD security auditing tool designed to detect missing HTTP security headers, insecure cookie flags, permissive CORS configurations, and publicly exposed sensitive files across web applications.

> ⚠️ **Legal Disclaimer:** This tool is intended strictly for defensive security auditing, local lab testing, and authorized targets. Do not scan systems without explicit permission.

## ✨ Key Features
- **HTTP Security Header Analysis:** Audits `Strict-Transport-Security` (HSTS), `Content-Security-Policy` (CSP), `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy`.
- **Information Disclosure Detection:** Flags exposed stack headers such as `X-Powered-By`.
- **Cookie & Session Hardening:** Checks `Set-Cookie` headers for missing `HttpOnly` and `SameSite` flags.
- **CORS Misconfiguration Testing:** Detects wildcard or reflected untrusted `Access-Control-Allow-Origin` policies.
- **Sensitive Path Checks:** Verifies that `.env`, `.git/config`, and `package.json` are blocked from public access.
- **CI/CD Ready:** Outputs structured **Markdown** or **JSON** reports and exits with code `1` when `High` or `Critical` issues are detected to fail insecure builds automatically.

## 🚀 Quick Start

```bash
# Clone the repository
git clone https://github.com
cd appsec-header-auditor

# Run a Markdown audit against a local application
node auditor.js http://localhost:3000 --out=audit-report.md

# Run a JSON audit for CI/CD ingestion
node auditor.js http://localhost:3000 --json
```

## 📊 Sample Output

| Severity | Category | Finding | Remediation |
| :--- | :--- | :--- | :--- |
| **High** | Session & Cookie Security | Cookie `session_id` Missing HttpOnly Flag | Set `HttpOnly` flag on session cookies to prevent JavaScript access via XSS. |
| **High** | HTTP Security Headers | Missing Content-Security-Policy (CSP) | Define a strict `Content-Security-Policy` header to mitigate XSS and data injection. |
| **Medium** | HTTP Security Headers | Missing Anti-Clickjacking Header | Add `X-Frame-Options: DENY` or `frame-ancestors` directive in CSP. |

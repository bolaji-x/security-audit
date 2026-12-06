#!/usr/bin/env node
import fs from 'node:fs';

const args = process.argv.slice(2);
const targetUrl = args[0];
const format = args.includes('--json') ? 'json' : 'markdown';
const outputFile = args.find(a => a.startsWith('--out='))?.split('=')[1];

if (!targetUrl || !targetUrl.startsWith('http')) {
  console.error('Usage: node auditor.js <http://localhost:3000> [--json|--markdown] [--out=report.md]');
  process.exit(1);
}

const REQUIRED_HEADERS = [
  {
    header: 'strict-transport-security',
    name: 'Missing HSTS Header',
    severity: 'Medium',
    remediation: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'
  },
  {
    header: 'content-security-policy',
    name: 'Missing Content-Security-Policy (CSP)',
    severity: 'High',
    remediation: "Define a strict Content-Security-Policy header to mitigate XSS and data injection."
  },
  {
    header: 'x-frame-options',
    name: 'Missing Anti-Clickjacking Header (X-Frame-Options)',
    severity: 'Medium',
    remediation: 'Add X-Frame-Options: DENY or frame-ancestors directive in CSP.'
  },
  {
    header: 'x-content-type-options',
    name: 'Missing X-Content-Type-Options',
    severity: 'Low',
    remediation: 'Add X-Content-Type-Options: nosniff to prevent MIME-type sniffing.'
  },
  {
    header: 'referrer-policy',
    name: 'Missing Referrer-Policy',
    severity: 'Low',
    remediation: 'Add Referrer-Policy: strict-origin-when-cross-origin.'
  }
];

async function runAudit(url) {
  const findings = [];
  const baseUrl = url.replace(/\/$/, '');

  // 1. Fetch Base URL & Inspect Security Headers
  const res = await fetch(baseUrl, { redirect: 'manual' });
  const headers = res.headers;

  for (const rule of REQUIRED_HEADERS) {
    if (!headers.get(rule.header)) {
      findings.push({
        category: 'HTTP Security Headers',
        title: rule.name,
        severity: rule.severity,
        endpoint: baseUrl,
        remediation: rule.remediation
      });
    }
  }

  // 2. Check Information Disclosure Headers
  const poweredBy = headers.get('x-powered-by');
  if (poweredBy) {
    findings.push({
      category: 'Information Disclosure',
      title: `Technology Stack Exposed via X-Powered-By (${poweredBy})`,
      severity: 'Low',
      endpoint: baseUrl,
      remediation: 'Disable X-Powered-By header (e.g., app.disable("x-powered-by") in Express).'
    });
  }

  // 3. Check Cookie Security Flags
  const setCookies = headers.getSetCookie ? headers.getSetCookie() : [];
  for (const cookie of setCookies) {
    const cookieName = cookie.split('=')[0];
    if (!/httponly/i.test(cookie)) {
      findings.push({
        category: 'Session & Cookie Security',
        title: `Cookie "${cookieName}" Missing HttpOnly Flag`,
        severity: 'High',
        endpoint: baseUrl,
        remediation: 'Set HttpOnly flag on session cookies to prevent JavaScript access via XSS.'
      });
    }
    if (!/samesite/i.test(cookie)) {
      findings.push({
        category: 'Session & Cookie Security',
        title: `Cookie "${cookieName}" Missing SameSite Attribute`,
        severity: 'Medium',
        endpoint: baseUrl,
        remediation: 'Set SameSite=Lax or SameSite=Strict to mitigate CSRF attacks.'
      });
    }
  }

  // 4. Check Permissive CORS Reflection
  const corsRes = await fetch(baseUrl, {
    headers: { Origin: 'https://untrusted-audit-origin.example' }
  });
  const acao = corsRes.headers.get('access-control-allow-origin');
  const acac = corsRes.headers.get('access-control-allow-credentials');

  if (acao === 'https://untrusted-audit-origin.example' || (acao === '*' && acac === 'true')) {
    findings.push({
      category: 'CORS Misconfiguration',
      title: 'Overly Permissive Cross-Origin Resource Sharing (CORS)',
      severity: 'High',
      endpoint: baseUrl,
      remediation: 'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted domains.'
    });
  }

  // 5. Check Common Exposed Configuration Files (Authorized Targets Only)
  const sensitiveFiles = ['/.env', '/.git/config', '/package.json'];
  for (const path of sensitiveFiles) {
    try {
      const fileRes = await fetch(`${baseUrl}${path}`, { redirect: 'manual' });
      const text = await fileRes.text();
      if (fileRes.status === 200 && (text.includes('DB_') || text.includes('[core]') || text.includes('"dependencies"'))) {
        findings.push({
          category: 'Sensitive File Exposure',
          title: `Publicly Accessible Configuration File (${path})`,
          severity: 'Critical',
          endpoint: `${baseUrl}${path}`,
          remediation: `Block public web server access to ${path} immediately.`
        });
      }
    } catch {
      // Ignore connection errors on individual file checks
    }
  }

  return {
    target: baseUrl,
    timestamp: new Date().toISOString(),
    totalFindings: findings.length,
    findings
  };
}

function formatMarkdown(report) {
  let md = `# Web Security Posture Audit Report\n\n`;
  md += `- **Target:** \`${report.target}\`\n`;
  md += `- **Scan Date:** ${report.timestamp}\n`;
  md += `- **Total Findings:** ${report.totalFindings}\n\n`;

  if (report.totalFindings === 0) {
    md += `✅ No common header, cookie, CORS, or exposed config issues detected.\n`;
    return md;
  }

  md += `| Severity | Category | Finding | Remediation |\n`;
  md += `| :--- | :--- | :--- | :--- |\n`;
  for (const f of report.findings) {
    md += `| **${f.severity}** | ${f.category} | ${f.title} | ${f.remediation} |\n`;
  }
  return md;
}

(async () => {
  try {
    const report = await runAudit(targetUrl);
    const output = format === 'json' ? JSON.stringify(report, null, 2) : formatMarkdown(report);

    if (outputFile) {
      fs.writeFileSync(outputFile, output);
      console.log(`Report saved to ${outputFile}`);
    } else {
      console.log(output);
    }

    const hasHighOrCritical = report.findings.some(f => f.severity === 'Critical' || f.severity === 'High');
    if (hasHighOrCritical) process.exit(1);
  } catch (err) {
    console.error(`Audit failed: ${err.message}`);
    process.exit(1);
  }
})();

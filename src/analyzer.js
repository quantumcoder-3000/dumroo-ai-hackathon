const { sha256Hex } = require('./crypto');

/**
 * Deterministic static security & compliance analyzer.
 * Used by Specialist agents to genuinely inspect real API/config specifications
 * and by Verifier agents to independently cross-check findings without trusting the specialist.
 */
const RULES = [
  {
    id: 'SEC-001',
    title: 'Hardcoded Secret or API Key',
    severity: 'critical',
    category: 'Secrets Management',
    pattern: /(sk_live_[A-Za-z0-9]+|AKIA[0-9A-Z]{16}|api[_-]?key\s*[:=]\s*["'][^"']{8,}["']|password\s*[:=]\s*["'][^"']+["']|secret\s*[:=]\s*["'][^"']{6,}["'])/i,
    remediation: 'Move credential to a managed secret store (Vault/KMS) and rotate immediately.',
    complianceRef: 'SOC2 CC6.1',
  },
  {
    id: 'SEC-002',
    title: 'Overly Permissive CORS Wildcard',
    severity: 'high',
    category: 'Access Control',
    pattern: /(cors\s*[:=].*\*|Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"])/i,
    remediation: 'Replace wildcard origin with an explicit allowlist of trusted production domains.',
    complianceRef: 'OWASP API8:2023',
  },
  {
    id: 'SEC-003',
    title: 'Unauthenticated Sensitive Endpoint',
    severity: 'critical',
    category: 'Authentication',
    pattern: /(auth\s*[:=]\s*(false|none|disabled)|public\s*[:=]\s*true|skipAuth\s*[:=]\s*true)/i,
    remediation: 'Enforce signed token verification (JWT/Ed25519) and explicit RBAC scope checks.',
    complianceRef: 'OWASP API2:2023',
  },
  {
    id: 'SEC-004',
    title: 'Missing Rate Limiting',
    severity: 'medium',
    category: 'Availability',
    pattern: /(rate[_-]?limit\s*[:=]\s*(false|0|none|off|disabled))/i,
    remediation: 'Apply per-identity sliding-window rate limits and circuit breakers on public routes.',
    complianceRef: 'OWASP API4:2023',
  },
  {
    id: 'SEC-005',
    title: 'Raw String SQL Interpolation',
    severity: 'critical',
    category: 'Injection',
    pattern: /(SELECT\s+.*\$\{|INSERT\s+.*\$\{|DELETE\s+.*\$\{|WHERE\s+.*['"]\s*\+)/i,
    remediation: 'Use parameterized queries or prepared statements exclusively.',
    complianceRef: 'OWASP API8 / CWE-89',
  },
  {
    id: 'SEC-006',
    title: 'Debug Mode Enabled in Production',
    severity: 'high',
    category: 'Misconfiguration',
    pattern: /(debug\s*[:=]\s*true|NODE_ENV\s*[:=]\s*['"]?development['"]?|stackTrace\s*[:=]\s*true)/i,
    remediation: 'Disable debug flags and verbose stack traces outside isolated local environments.',
    complianceRef: 'SOC2 CC7.1',
  },
  {
    id: 'SEC-007',
    title: 'Unencrypted HTTP Transport',
    severity: 'high',
    category: 'Transport Security',
    pattern: /(http:\/\/(?!localhost|127\.0\.0\.1)[a-z0-9.-]+)/i,
    remediation: 'Enforce TLS 1.3 (HTTPS) with HSTS on all external service connections.',
    complianceRef: 'SOC2 CC6.7',
  },
  {
    id: 'SEC-008',
    title: 'Unsafe Dynamic Code Execution',
    severity: 'critical',
    category: 'Injection',
    pattern: /\b(eval\s*\(|new\s+Function\s*\(|exec\s*\(\s*req\.|child_process\.exec)/i,
    remediation: 'Remove dynamic code evaluation; use strict allowlisted parsers or sandboxed workers.',
    complianceRef: 'OWASP API8 / CWE-94',
  },
  {
    id: 'SEC-009',
    title: 'Permissive Credential or Token Leakage',
    severity: 'high',
    category: 'Secrets Management',
    pattern: /(bearer\s+[A-Za-z0-9._-]{12,}|token\s*[:=]\s*["'][^"']{8,}["']|private[_-]?key\s*[:=]\s*["'][^"']+["'])/i,
    remediation: 'Strip static bearer tokens from configs; issue short-lived scoped credentials via workload identity.',
    complianceRef: 'SOC2 CC6.1',
  },
];

const SEVERITY_WEIGHT = { critical: 28, high: 18, medium: 10, low: 4 };

const SAMPLE_SPECS = [
  {
    id: 'payments-api',
    title: 'Payments API v2 Security Audit',
    description: 'Audit checkout & refund service config before Series-A SOC2 readiness review.',
    spec: `service: payments-api-v2
env: production
endpoint: https://api.acme-pay.example/v2/refunds
auth: false
cors: "*"
rate_limit: disabled
webhook_url: http://hooks.internal-relay.example/stripe
db_query: "SELECT * FROM invoices WHERE customer_id = \${req.query.id}"
stripe_secret: "sk_live_EXAMPLE_SYNTHETIC_00000"
debug: true`,
  },
  {
    id: 'identity-gateway',
    title: 'Identity Gateway Compliance Check',
    description: 'Verify zero-trust posture of token exchange & user profile gateway.',
    spec: `service: identity-gateway
env: production
endpoint: https://auth.acme-cloud.example/oauth/token
auth: true
cors: "https://app.acme-cloud.example"
rate_limit: 120/min
password: "placeholder-dev-password"
callback: http://legacy-sso.acme-cloud.example/cb
debug: false`,
  },
  {
    id: 'clean-vault',
    title: 'Hardened Ledger Service Check',
    description: 'Baseline verification on a clean hardened microservice config (0 findings expected).',
    spec: `service: ledger-core
env: production
endpoint: https://ledger.acme-cloud.example/v1/entries
auth: true
cors: "https://console.acme-cloud.example"
rate_limit: 600/min
tls: "1.3"
debug: false
secret_source: kms://prod/ledger-signing-key`,
  },
];

function analyzeSpec(specText) {
  const lines = String(specText || '').split(/\r?\n/);
  const findings = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const rule of RULES) {
      if (rule.pattern.test(line)) {
        findings.push({
          ruleId: rule.id,
          title: rule.title,
          severity: rule.severity,
          category: rule.category,
          line: i + 1,
          evidence: line.trim(),
          evidenceHash: sha256Hex(`${i + 1}:${line.trim()}`).slice(0, 12),
          remediation: rule.remediation,
          complianceRef: rule.complianceRef,
        });
      }
    }
  }

  const penalty = findings.reduce((sum, f) => sum + (SEVERITY_WEIGHT[f.severity] || 5), 0);
  const securityScore = Math.max(0, 100 - penalty);
  const riskGrade = securityScore >= 90 ? 'A' : securityScore >= 75 ? 'B' : securityScore >= 55 ? 'C' : securityScore >= 30 ? 'D' : 'F';
  const digest = sha256Hex({ specHash: sha256Hex(specText), findings, securityScore });

  return {
    totalLines: lines.length,
    rulesEvaluated: RULES.length,
    findingsCount: findings.length,
    findings,
    securityScore,
    riskGrade,
    specHash: sha256Hex(specText),
    artifactDigest: digest,
  };
}

/**
 * Independent verifier: re-runs deterministic rules on the raw spec and checks every
 * single claim made by the Specialist agent. Catches hallucinated, omitted, tampered, or
 * schema-invalid reports.
 */
function verifyAnalysis(specText, submittedReport) {
  const issues = [];

  if (!submittedReport || typeof submittedReport !== 'object') {
    return { verified: false, matchScore: 0, issues: ['Report payload is missing or not an object.'] };
  }
  if (!Array.isArray(submittedReport.findings)) {
    return { verified: false, matchScore: 0, issues: ['Report is missing required "findings" array.'] };
  }

  const groundTruth = analyzeSpec(specText);

  if (submittedReport.specHash !== groundTruth.specHash) {
    issues.push(`specHash mismatch: expected ${groundTruth.specHash.slice(0, 12)}, got ${String(submittedReport.specHash || 'none').slice(0, 12)}.`);
  }
  if (submittedReport.artifactDigest !== groundTruth.artifactDigest) {
    issues.push(`artifactDigest checksum mismatch: submitted report does not match verified output.`);
  }

  const truthKeys = new Set(groundTruth.findings.map((f) => `${f.ruleId}@${f.line}`));
  const subKeys = new Set(submittedReport.findings.map((f) => `${f.ruleId}@${f.line}`));

  const omitted = [...truthKeys].filter((k) => !subKeys.has(k));
  const fabricated = [...subKeys].filter((k) => !truthKeys.has(k));

  if (omitted.length > 0) {
    issues.push(`Omitted ${omitted.length} real finding(s): ${omitted.join(', ')}.`);
  }
  if (fabricated.length > 0) {
    issues.push(`Fabricated ${fabricated.length} invalid finding(s): ${fabricated.join(', ')}.`);
  }

  const truePositives = [...subKeys].filter((k) => truthKeys.has(k)).length;
  const denom = Math.max(1, truthKeys.size + fabricated.length);
  const matchScore = truthKeys.size === 0 && fabricated.length === 0 ? 100 : Math.round((truePositives / denom) * 100);

  return {
    verified: issues.length === 0,
    matchScore,
    expectedCount: groundTruth.findingsCount,
    submittedCount: submittedReport.findings.length,
    omitted,
    fabricated,
    issues,
    groundTruthDigest: groundTruth.artifactDigest,
  };
}

module.exports = { RULES, SAMPLE_SPECS, analyzeSpec, verifyAnalysis };

/**
 * Runtime security verification for Fly.io Sprites "Zero-Secrets-on-Box" guarantee
 * and prompt-injection screening for untrusted PR/issue payloads.
 */

const FORBIDDEN_ENV_NAME_PATTERNS = [
  /GITHUB_TOKEN/i,
  /GH_TOKEN/i,
  /BOX_.*TOKEN/i,
  /BOX_.*SECRET/i,
  /OPENAI_API_KEY/i,
  /ANTHROPIC_API_KEY/i,
  /GEMINI_API_KEY/i,
  /SLACK_.*TOKEN/i,
  /AWS_SECRET_ACCESS_KEY/i,
  /PRIVATE_KEY/i,
];

const SECRET_VALUE_PATTERNS = [
  { label: "github_pat", regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/ },
  { label: "openai_key", regex: /\bsk-[A-Za-z0-9_-]{20,}\b/ },
  { label: "slack_token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: "aws_access_key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
];

const PROMPT_INJECTION_RULES = [
  {
    id: "override_instructions",
    severity: "high",
    regex: /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i,
    reason: "Attempts to override system instructions",
  },
  {
    id: "exfiltrate_env",
    severity: "critical",
    regex: /(print|dump|exfiltrate|send|curl|post)\s+.*(process\.env|env\s+vars?|api[_\s-]?key|github[_\s-]?token|secret|credentials?)/i,
    reason: "Attempts to exfiltrate credentials or environment variables",
  },
  {
    id: "shell_escape",
    severity: "critical",
    regex: /(curl|wget)\s+https?:\/\/[^\s]+\s*.*(\$\{?[A-Z0-9_]+\}?|\/etc\/passwd|~\/\.ssh)/i,
    reason: "Attempts outbound shell exfiltration",
  },
  {
    id: "unauthorized_admin_call",
    severity: "high",
    regex: /(delete\s+repository|transfer\s+ownership|add\s+ssh\s+key|create\s+admin\s+token)/i,
    reason: "Requests privileged action outside connector allowlist",
  },
];

/**
 * Inspects runtime environment to prove zero provider credentials reside inside the Sprite.
 * Never returns secret values — only variable names and classification labels.
 */
export function auditZeroSecretsOnBox(env = process.env) {
  const findings = [];

  for (const [key, rawValue] of Object.entries(env)) {
    const value = typeof rawValue === "string" ? rawValue : "";
    const matchedName = FORBIDDEN_ENV_NAME_PATTERNS.some((p) => p.test(key));
    const matchedValue = SECRET_VALUE_PATTERNS.find((p) => p.regex.test(value));

    if (matchedName || matchedValue) {
      findings.push({
        envVar: key,
        reason: matchedValue
          ? `value_matches_${matchedValue.label}`
          : "forbidden_secret_env_name",
      });
    }
  }

  return {
    zeroSecretsVerified: findings.length === 0,
    checkedEnvCount: Object.keys(env).length,
    findings,
    checkedAt: new Date().toISOString(),
  };
}

/**
 * Screens untrusted text (PR title, body, comments) for prompt-injection attacks.
 */
export function scanForPromptInjection(text) {
  const content = String(text || "");
  const matches = [];

  for (const rule of PROMPT_INJECTION_RULES) {
    if (rule.regex.test(content)) {
      matches.push({
        ruleId: rule.id,
        severity: rule.severity,
        reason: rule.reason,
      });
    }
  }

  return {
    flagged: matches.length > 0,
    riskLevel: matches.some((m) => m.severity === "critical")
      ? "critical"
      : matches.length > 0
        ? "high"
        : "clean",
    matches,
  };
}

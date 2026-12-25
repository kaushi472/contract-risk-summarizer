const RULES = [
  {
    id: 'auto_renewal',
    label: 'Auto-Renewal Clause',
    severity: 'medium',
    weight: 15,
    patterns: [/auto-?renew/i, /automatically renew/i, /evergreen/i],
  },
  {
    id: 'unlimited_liability',
    label: 'Unlimited / Broad Liability',
    severity: 'high',
    weight: 25,
    patterns: [/unlimited liability/i, /indemnify.*hold harmless/i, /consequential damages/i],
  },
  {
    id: 'short_notice',
    label: 'Short Termination Notice',
    severity: 'medium',
    weight: 15,
    patterns: [/terminate.*(3|5|7|10)\s*days/i, /immediate termination/i],
  },
  {
    id: 'penalty_fee',
    label: 'Late Fee / Penalty',
    severity: 'low',
    weight: 10,
    patterns: [/late fee/i, /penalty/i, /liquidated damages/i, /interest of \d+%/i],
  },
  {
    id: 'exclusive_lock',
    label: 'Exclusivity / Lock-in',
    severity: 'high',
    weight: 20,
    patterns: [/exclusiv(e|ity)/i, /non-?compete/i, /lock-?in/i],
  },
];

export function analyzeContractText(rawText = '') {
  const text = String(rawText || '').trim();
  const findings = [];
  let score = 0;

  for (const rule of RULES) {
    const matched = rule.patterns.some((rx) => rx.test(text));
    if (matched) {
      score += rule.weight;
      findings.push({
        id: rule.id,
        label: rule.label,
        severity: rule.severity,
        weight: rule.weight,
      });
    }
  }

  const riskScore = Math.min(100, score);
  const riskLevel =
    riskScore >= 60 ? 'high' : riskScore >= 25 ? 'medium' : 'low';

  const summary =
    findings.length === 0
      ? 'No high-priority risk clauses detected by rule scan.'
      : `Detected ${findings.length} risk signal(s): ${findings.map((f) => f.label).join(', ')}.`;

  return { riskScore, riskLevel, summary, findings };
}

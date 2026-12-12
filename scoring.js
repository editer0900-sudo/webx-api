'use strict';
// Transparent, evidence-backed scoring. Checks may pass, fail, be skipped because
// they are not applicable, or be unavailable because the environment cannot measure
// them. Unavailable checks are never treated as passes.

const SEVERITY = { high: 3, medium: 2, low: 1 };

function grade(score) {
  if (typeof score !== 'number') return 'Incomplete';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 50) return 'D';
  return 'F';
}

function scoreChecks(checks, weights) {
  const categories = {};
  for (const [name, weight] of Object.entries(weights)) {
    const items = checks.filter(c => c.cat === name);
    const passedItems = items.filter(c => c.status === 'pass');
    const failedItems = items.filter(c => c.status === 'fail');
    const skippedItems = items.filter(c => c.status === 'skip');
    const unavailableItems = items.filter(c => c.status === 'unavailable');
    const measured = [...passedItems, ...failedItems];
    const coverage = items.length ? measured.length / items.length : 0;
    const possible = measured.reduce((sum, c) => sum + (SEVERITY[c.sev] || 1), 0);
    const lost = failedItems.reduce((sum, c) => sum + (SEVERITY[c.sev] || 1), 0);
    const raw = possible ? Math.round(100 * (1 - lost / possible)) : null;
    // Incomplete coverage is disclosed and slightly discounted, never hidden.
    const score = raw === null ? null : Math.round(raw * (0.6 + 0.4 * coverage));
    categories[name] = {
      score,
      rawScore: raw,
      coverage: Math.round(coverage * 100),
      confidence: coverage >= 0.85 ? 'high' : coverage >= 0.6 ? 'medium' : 'low',
      passed: passedItems.length,
      failed: failedItems.length,
      skipped: skippedItems.length,
      unavailable: unavailableItems.length,
      total: items.length,
      weight
    };
  }

  const allMeasured = checks.filter(c => c.status === 'pass' || c.status === 'fail').length;
  const overallCoverage = checks.length ? allMeasured / checks.length : 0;
  const usable = Object.entries(categories).filter(([, value]) => typeof value.score === 'number');
  const weightSum = usable.reduce((sum, [, value]) => sum + value.weight, 0);
  const overall = overallCoverage < 0.6 || !weightSum
    ? null
    : Math.round(usable.reduce((sum, [name, value]) => sum + value.score * value.weight, 0) / weightSum);

  return {
    score: overall,
    grade: grade(overall),
    coverage: Math.round(overallCoverage * 100),
    categories,
    methodology: {
      weights: weights,
      severityPoints: SEVERITY,
      formula: 'category = (1 - failedSeverity / measuredSeverity) x 100 x (0.6 + 0.4 x coverage); overall = weighted mean of categories',
      note: 'skip and unavailable checks are excluded from the denominator and disclosed; below 60% measured coverage the overall score is withheld.'
    },
    issues: checks.filter(c => c.status === 'fail').sort((a, b) => (SEVERITY[b.sev] || 1) - (SEVERITY[a.sev] || 1)),
    passed: checks.filter(c => c.status === 'pass').map(c => ({ cat: c.cat, name: c.name, evidence: c.evidence || '' })),
    warnings: checks.filter(c => c.status === 'skip' || c.status === 'unavailable').map(c => ({
      cat: c.cat, name: c.name, status: c.status, reason: c.evidence || c.note || 'Not measured.'
    }))
  };
}

module.exports = { scoreChecks, SEVERITY, grade };

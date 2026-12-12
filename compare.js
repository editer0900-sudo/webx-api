'use strict';
// Side-by-side comparison of two stored reports. Every number comes from the
// reports themselves; withheld scores stay withheld instead of becoming zero.

const CATEGORIES = [
  'Accessibility', 'Performance', 'Security', 'Mobile', 'Links',
  'SEO', 'Domain', 'Reliability', 'Code Quality'
];

function issueKey(issue) {
  const source = issue && typeof issue === 'object' ? issue : {};
  return [source.cat, source.name, source.sev].map(value => String(value == null ? '' : value)).join('|');
}

function numberOrNull(value) {
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

function delta(a, b) {
  const left = numberOrNull(a), right = numberOrNull(b);
  return left === null || right === null ? null : right - left;
}

function describeDelta(value, unit = '') {
  if (value === null || typeof value !== 'number') return 'unavailable';
  const formatted = value > 0 ? `+${value}` : String(value);
  return unit ? `${formatted}${unit}` : formatted;
}

function meta(report) {
  const source = report && typeof report === 'object' ? report : {};
  return {
    id: source.id == null ? null : String(source.id),
    url: source.url == null ? null : String(source.url),
    finishedAt: source.finishedAt == null ? null : source.finishedAt,
    score: numberOrNull(source.score),
    grade: source.grade == null ? null : String(source.grade),
    coverage: numberOrNull(source.coverage)
  };
}

function categoryScore(report, name) {
  const categories = report && typeof report.categories === 'object' && report.categories ? report.categories : {};
  const entry = categories[name];
  if (entry && typeof entry === 'object') return numberOrNull(entry.score);
  return numberOrNull(entry);
}

function issues(report) {
  const list = report && Array.isArray(report.issues) ? report.issues : [];
  const seen = new Set();
  return list.filter(issue => {
    const key = issueKey(issue);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function summaryText(a, b, scoreDelta, coverageDelta, changes, counts) {
  const score = scoreDelta === null
    ? 'Scores were unavailable for at least one report.'
    : `Score changed by ${describeDelta(scoreDelta)} points.`;
  const coverage = coverageDelta === null
    ? 'Coverage comparison was unavailable.'
    : `Coverage changed by ${describeDelta(coverageDelta, ' percentage points')}.`;
  return [
    score,
    coverage,
    `${counts.newIssues} new, ${counts.resolvedIssues} resolved and ${counts.persistentIssues} persistent issues.`,
    `Category changes: ${changes.improved} improved, ${changes.regressed} regressed, ${changes.unchanged} unchanged.`
  ].join(' ');
}

function compareReports(a, b) {
  if (!a || typeof a !== 'object' || !b || typeof b !== 'object') {
    throw new TypeError('Two report objects are required for comparison.');
  }

  const aMeta = meta(a), bMeta = meta(b);
  const scoreDelta = delta(aMeta.score, bMeta.score);
  const coverageDelta = delta(aMeta.coverage, bMeta.coverage);
  const categoryDelta = {};
  for (const name of CATEGORIES) categoryDelta[name] = delta(categoryScore(a, name), categoryScore(b, name));

  const aIssues = issues(a), bIssues = issues(b);
  const aKeys = new Map(aIssues.map(issue => [issueKey(issue), issue]));
  const bKeys = new Map(bIssues.map(issue => [issueKey(issue), issue]));

  const newIssues = bIssues.filter(issue => !aKeys.has(issueKey(issue)));
  const resolvedIssues = aIssues.filter(issue => !bKeys.has(issueKey(issue)));
  const persistentIssues = bIssues.filter(issue => aKeys.has(issueKey(issue)));

  // Issue movement is the most concrete "change" for a reader: a resolved
  // finding improved, a new finding regressed, and a shared finding persisted.
  const changes = {
    improved: resolvedIssues.length,
    regressed: newIssues.length,
    unchanged: persistentIssues.length
  };

  return {
    a: aMeta,
    b: bMeta,
    scoreDelta,
    coverageDelta,
    categoryDelta,
    newIssues,
    resolvedIssues,
    persistentIssues,
    changes,
    summary: summaryText(aMeta, bMeta, scoreDelta, coverageDelta, changes, {
      newIssues: newIssues.length,
      resolvedIssues: resolvedIssues.length,
      persistentIssues: persistentIssues.length
    })
  };
}

module.exports = { compareReports, issueKey, CATEGORIES };

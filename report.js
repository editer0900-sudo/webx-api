'use strict';
const PDFDocument = require('pdfkit');

const COLORS = { high: '#d92d20', medium: '#dc6803', low: '#b54708' };

function safeUrl(raw) {
  try {
    const u = new URL(String(raw));
    for (const key of [...u.searchParams.keys()]) {
      if (/key|token|secret|password|auth|session/i.test(key)) u.searchParams.set(key, '[redacted]');
    }
    return u.href.slice(0, 180);
  } catch { return String(raw || '').slice(0, 180); }
}

function heading(doc, text) {
  if (doc.y > doc.page.height - 120) doc.addPage();
  doc.moveDown(1).font('Helvetica-Bold').fontSize(14).fillColor('#101828').text(text);
  doc.moveDown(0.3).font('Helvetica').fontSize(9.5).fillColor('#344054');
}

function row(doc, label, value, width = 260) {
  doc.font('Helvetica-Bold').fontSize(9).fillColor('#344054').text(label, 48, doc.y, { continued: true, width: 150 });
  doc.font('Helvetica').fillColor('#111827').text(String(value ?? '—'), { width });
}

function deltaLabel(value, unit = '') {
  if (typeof value !== 'number' || !Number.isFinite(value)) return 'unavailable';
  return `${value > 0 ? '+' : ''}${value}${unit}`;
}

function comparisonBlock(doc, comparison) {
  const data = comparison && typeof comparison === 'object' ? comparison : {};
  heading(doc, 'Comparison section');
  row(doc, 'Compared website', data.b && data.b.url ? safeUrl(data.b.url) : 'unavailable');
  row(doc, 'Score change', deltaLabel(data.scoreDelta, ' points'));
  row(doc, 'Coverage change', deltaLabel(data.coverageDelta, ' percentage points'));
  if (data.summary) {
    doc.moveDown(0.3).font('Helvetica').fontSize(9).fillColor('#475467')
      .text(String(data.summary).slice(0, 600), { width: 500 });
  }

  const deltas = Object.entries(data.categoryDelta || {})
    .filter(([, value]) => typeof value === 'number' && Number.isFinite(value));
  doc.moveDown(0.4).font('Helvetica-Bold').fontSize(9.5).fillColor('#101828').text('Category deltas');
  if (!deltas.length) doc.font('Helvetica').fontSize(9).fillColor('#475467').text('No category deltas were reported.');
  else deltas.forEach(([name, value]) => row(doc, name, deltaLabel(value)));

  const group = (title, items, emptyText) => {
    if (doc.y > doc.page.height - 140) doc.addPage();
    const list = Array.isArray(items) ? items : [];
    doc.moveDown(0.4).font('Helvetica-Bold').fontSize(9.5).fillColor('#101828').text(`${title} (${list.length})`);
    if (!list.length) {
      doc.font('Helvetica').fontSize(9).fillColor('#475467').text(emptyText);
      return;
    }
    list.slice(0, 12).forEach(issue => {
      doc.font('Helvetica').fontSize(9).fillColor(COLORS[issue && issue.sev] || '#344054')
        .text(`[${String((issue && issue.sev) || '').toUpperCase()}] ${(issue && issue.cat) || ''} — ${(issue && issue.name) || ''}`);
    });
    if (list.length > 12) doc.font('Helvetica-Oblique').fontSize(8).fillColor('#667085')
      .text(`Plus ${list.length - 12} more in the online comparison view.`);
  };
  group('New issues in the compared report', data.newIssues, 'None.');
  group('Resolved issues', data.resolvedIssues, 'None.');
  group('Persistent issues', data.persistentIssues, 'None.');
}

function pdf(report, options = {}) {
  const r = report;
  const doc = new PDFDocument({
    margin: 48,
    size: 'A4',
    bufferPages: true,
    info: { Title: 'WEBX TEST AI quality report', Author: 'WEBX TEST AI', Subject: safeUrl(r.url) }
  });

  doc.rect(0, 0, doc.page.width, 112).fill('#080810');
  doc.fillColor('#ffffff').font('Helvetica-Bold').fontSize(23).text('WEBX TEST AI', 48, 30);
  doc.font('Helvetica').fontSize(10).fillColor('#ffd0a6').text('Website quality report', 48, 62);
  doc.text(`${safeUrl(r.url)}  |  ${new Date(r.finishedAt).toUTCString()}`, 48, 78, { width: 500 });

  doc.fillColor('#111827').font('Helvetica-Bold').fontSize(42)
    .text(typeof r.score === 'number' ? `${r.score}/100` : 'Score withheld', 48, 138, { continued: true })
    .fontSize(15).fillColor('#d92d20').text(`   Grade ${r.grade || 'Incomplete'}`);
  doc.moveDown(0.4).font('Helvetica').fontSize(9.5).fillColor('#475467')
    .text(`Coverage: ${r.coverage ?? 0}% of configured checks measured. ${r.summary ? r.summary.headline : ''}`, { width: 500 });

  heading(doc, 'Category scores');
  for (const [name, category] of Object.entries(r.categories || {})) {
    const label = name === 'Security' ? 'Security configuration' : name === 'Mobile' ? 'Mobile responsiveness' : name;
    row(doc, label, category.score === null
      ? `withheld (${category.coverage}% coverage)`
      : `${category.score}/100 — ${category.passed} passed, ${category.failed} failed, ${category.unavailable} unavailable`);
  }

  if (options.comparison) comparisonBlock(doc, options.comparison);

  heading(doc, 'Testing coverage and methodology');
  const passed = (r.passed || []).length, failed = (r.issues || []).length, warned = (r.warnings || []).length;
  row(doc, 'Checks recorded', `${passed + failed + warned} (${passed} passed, ${failed} failed, ${warned} skipped/unavailable)`);
  row(doc, 'Method', (r.methodology && r.methodology.formula) || 'Severity-weighted checks with disclosed coverage.');
  row(doc, 'Withholding rule', (r.methodology && r.methodology.note) || 'Scores may be withheld when coverage is too low.');
  row(doc, 'Report version', r.reportVersion || r.engine || '1.1.0');

  heading(doc, 'Prioritised findings');
  if (r.summary && r.summary.prioritized && r.summary.prioritized.length) {
    r.summary.prioritized.forEach((item, index) => {
      doc.font('Helvetica-Bold').fontSize(9.5).fillColor(COLORS[item.severity] || '#334155')
        .text(`${index + 1}. [${String(item.severity).toUpperCase()}] ${item.title}`);
      doc.font('Helvetica').fontSize(9).fillColor('#475467')
        .text(`Impact: ${item.impact}`, { indent: 14 })
        .text(`Fix: ${item.fix}`, { indent: 14 }).moveDown(0.3);
    });
  } else {
    doc.text('No failed checks were recorded.');
  }

  heading(doc, 'Detailed issues and explanations');
  if (!(r.issues || []).length) doc.text('No issues detected by the automated checks.');
  for (const issue of r.issues || []) {
    if (doc.y > doc.page.height - 150) doc.addPage();
    doc.font('Helvetica-Bold').fontSize(10).fillColor(COLORS[issue.sev] || '#334155')
      .text(`[${String(issue.sev).toUpperCase()}] ${issue.cat} — ${issue.name}`);
    doc.font('Helvetica').fontSize(9).fillColor('#344054');
    if (issue.detail) doc.text(`Evidence: ${issue.detail}`, { indent: 10 });
    if (issue.ai) doc.text(`AI explanation: ${issue.ai}`, { indent: 10 });
    else {
      doc.text(`Why it matters: ${issue.why}`, { indent: 10 });
      doc.text(`Recommended fix: ${issue.fix}`, { indent: 10 });
    }
    doc.moveDown(0.5);
  }

  heading(doc, 'Broken links');
  const broken = (r.metrics && r.metrics.links && r.metrics.links.broken) || [];
  if (!broken.length) doc.text('No broken internal links were detected in the checked set.');
  else broken.slice(0, 25).forEach(item => doc.fontSize(9).text(`${safeUrl(item.url)} — ${item.error || 'HTTP ' + item.status}`));

  heading(doc, 'Accessibility issues');
  const a11y = (r.issues || []).filter(i => i.cat === 'Accessibility');
  if (!a11y.length) doc.text('No accessibility checks failed.');
  else a11y.forEach(issue => doc.fontSize(9).text(`${issue.name} — ${issue.detail || issue.why}`));

  heading(doc, 'Performance measurements');
  const perf = (r.metrics && r.metrics.perf) || {};
  row(doc, 'Time to first byte', `${perf.ttfb ?? '—'} ms`);
  row(doc, 'Document download', `${perf.total ?? '—'} ms`);
  row(doc, 'HTML / CSS / JS', `${perf.htmlKB ?? '—'} KB / ${perf.cssKB ?? '—'} KB / ${perf.jsKB ?? '—'} KB`);
  row(doc, 'Linked resources', String(perf.requests ?? '—'));
  const perfWarnings = (r.warnings || []).filter(w => w.cat === 'Performance');
  if (perfWarnings.length) {
    doc.moveDown(0.4).font('Helvetica-Oblique').fontSize(9).fillColor('#667085')
      .text('Unavailable performance metrics: ' + perfWarnings.map(w => w.name).join('; '));
  }

  heading(doc, 'Security findings');
  const security = (r.issues || []).filter(i => i.cat === 'Security');
  if (!security.length) doc.text('No security configuration checks failed.');
  else security.forEach(issue => doc.fontSize(9).text(`${issue.name} — ${issue.detail || issue.why}`));

  heading(doc, 'Recommended fixes');
  const recommendations = (r.issues || []).slice(0, 15);
  if (!recommendations.length) doc.text('Continue periodic scans and manual verification.');
  else recommendations.forEach((issue, index) => doc.fontSize(9).text(`${index + 1}. ${issue.name}: ${issue.fix}`));

  heading(doc, 'Skipped and unavailable checks');
  if (!(r.warnings || []).length) doc.text('None. Every configured check was evaluated.');
  else (r.warnings || []).forEach(w => doc.fontSize(9).text(`${w.cat} — ${w.name}: ${w.reason}`));

  heading(doc, 'Limitations');
  doc.font('Helvetica-Oblique').fontSize(9).fillColor('#475467').text([
    'This is an automated first-pass audit. Pages are fetched and parsed; untrusted JavaScript is never executed by the scan server.',
    'Browser-based viewport, console and Core Web Vitals checks require an explicitly configured Chromium instance and are reported as unavailable otherwise.',
    'Automated accessibility checks cannot replace manual screen-reader and keyboard testing.',
    'Security checks observe public configuration only; they are not a penetration test.',
    'External links are sampled conservatively and may be excluded by target policies.'
  ].join(' '));

  const range = doc.bufferedPageRange();
  for (let i = range.start; i < range.start + range.count; i++) {
    doc.switchToPage(i);
    doc.font('Helvetica').fontSize(8).fillColor('#98a2b3')
      .text(`WEBX TEST AI  ·  ${r.reportVersion || '1.1.0'}  ·  page ${i - range.start + 1} of ${range.count}`,
        48, doc.page.height - 30, { width: doc.page.width - 96, align: 'center' });
  }
  doc.end();
  return doc;
}

module.exports = { pdf, safeUrl };

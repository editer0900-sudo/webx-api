'use strict';
// Report explanations. The account's own provider connection is used when one
// exists; the legacy ANTHROPIC_API_KEY remains an explicit server-side fallback.
// A failed provider is never silently replaced by another provider: only the
// explicitly configured WEBX_AI_FALLBACK_PROVIDER may be tried.
const { config } = require('./config');
const { warn } = require('./log');
const providerStore = require('./providerStore');
const providerClient = require('./providerClient');

const PREFERENCE = ['anthropic', 'openai', 'gemini'];

function ruleBasedSummary(report) {
  const counts = report.issues.reduce((acc, issue) => {
    acc[issue.sev] = (acc[issue.sev] || 0) + 1;
    return acc;
  }, {});
  const top = report.issues.slice(0, 5).map((issue, index) => ({
    rank: index + 1,
    title: issue.name,
    severity: issue.sev,
    category: issue.cat,
    impact: issue.why,
    fix: issue.fix
  }));
  const incomplete = report.warnings.filter(warning => warning.status === 'unavailable').length;
  const headline = report.issues.length
    ? `${report.issues.length} issue${report.issues.length === 1 ? '' : 's'} need attention, led by ${counts.high || 0} high-severity finding${counts.high === 1 ? '' : 's'}.`
    : 'No automated checks failed for the measurable parts of this page.';
  return {
    headline,
    counts,
    prioritized: top,
    coverageNote: incomplete
      ? `${incomplete} check${incomplete === 1 ? '' : 's'} could not be measured in this environment and are excluded from the score.`
      : 'All configured checks were measurable.',
    generatedBy: 'rule-based analysis of detected evidence'
  };
}

function credentialsFor(owner, provider) {
  if (providerStore.get(owner, provider)) {
    const secret = providerStore.secret(owner, provider);
    return { provider, apiKey: secret.apiKey, model: secret.model, source: 'account' };
  }
  if (provider === 'anthropic' && config.aiKey) {
    return { provider, apiKey: config.aiKey, model: config.aiModel, source: 'environment' };
  }
  return null;
}

function selectProvider(owner) {
  const configured = providerStore.list(owner).map(item => item.provider);
  const preferred = config.aiProvider && configured.includes(config.aiProvider)
    ? config.aiProvider
    : PREFERENCE.find(provider => configured.includes(provider));
  if (preferred) return credentialsFor(owner, preferred);
  if (config.aiKey) {
    return { provider: 'anthropic', apiKey: config.aiKey, model: config.aiModel, source: 'environment' };
  }
  return null;
}

async function applyExplanations(selection, report, list) {
  const array = await providerClient.explain(selection.provider, selection.apiKey, selection.model, {
    url: report.url || '',
    issues: list
  });
  list.forEach((issue, index) => {
    if (typeof array[index] === 'string' && array[index].trim()) issue.ai = array[index].slice(0, 700);
  });
  return array.length;
}

async function aiExplain(report, options = {}) {
  report.summary = ruleBasedSummary(report);
  const list = (report.issues || []).slice(0, 12);
  if (!list.length) return 'rule-based';
  const owner = String(options.owner || 'local');

  let selection;
  try {
    selection = selectProvider(owner);
  } catch (error) {
    warn('ai_provider_unavailable', { reason: error && error.message });
    report.summary.aiNote = 'The saved provider key could not be used. Built-in explanations are shown.';
    return 'rule-based';
  }
  if (!selection) return 'rule-based';

  const label = selection.provider + (selection.model ? ':' + selection.model : '');
  try {
    await applyExplanations(selection, report, list);
    return label;
  } catch (error) {
    const reason = providerClient.friendlyError(error);
    warn('ai_provider_failed', { provider: selection.provider, source: selection.source, reason });

    if (config.aiFallbackProvider && config.aiFallbackProvider !== selection.provider) {
      try {
        const fallback = credentialsFor(owner, config.aiFallbackProvider);
        if (!fallback) {
          warn('ai_fallback_unavailable', { provider: config.aiFallbackProvider });
        } else {
          await applyExplanations(fallback, report, list);
          warn('ai_fallback_used', { from: selection.provider, to: fallback.provider, reason });
          return fallback.provider + (fallback.model ? ':' + fallback.model : '') + ':fallback';
        }
      } catch (fallbackError) {
        warn('ai_fallback_failed', {
          provider: config.aiFallbackProvider,
          reason: providerClient.friendlyError(fallbackError)
        });
      }
    }

    report.summary.aiNote = 'AI explanations were unavailable; built-in explanations are shown.';
    return 'rule-based';
  }
}

module.exports = { aiExplain, ruleBasedSummary, selectProvider };

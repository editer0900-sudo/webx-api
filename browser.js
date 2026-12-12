'use strict';
// Optional browser evidence. Untrusted pages are only ever rendered inside a
// sandboxed browser process when WEBX_BROWSER=playwright; they are never executed
// in the API server. When no browser is installed, checks are marked unavailable.
const { config } = require('../config');

const UNAVAILABLE = [
  ['Mobile', 'Rendered page fits a 390px viewport', 'high', 'Real viewport measurement requires a configured Chromium browser.'],
  ['Mobile', 'Tap targets are at least 24px', 'medium', 'Real viewport measurement requires a configured Chromium browser.'],
  ['Code Quality', 'No browser console errors', 'high', 'Console capture requires a configured Chromium browser.'],
  ['Code Quality', 'No failed network requests while rendering', 'medium', 'Network capture requires a configured Chromium browser.'],
  ['Performance', 'Largest Contentful Paint under 2.5s', 'medium', 'Field/lab Core Web Vitals require a configured Chromium browser.'],
  ['Performance', 'Cumulative Layout Shift under 0.1', 'medium', 'Field/lab Core Web Vitals require a configured Chromium browser.']
];

function unavailable(check, reason) {
  for (const [cat, name, sev, why] of UNAVAILABLE) {
    check(cat, name, false, sev, why, 'Enable a local Playwright Chromium install and set WEBX_BROWSER=playwright.', reason, { status: 'unavailable', evidence: reason });
  }
}

async function collect(url) {
  let playwright;
  try { playwright = require('playwright'); }
  catch { throw new Error('Playwright is not installed in this deployment.'); }
  const browser = await playwright.chromium.launch({
    headless: true,
    executablePath: config.browserPath || undefined,
    args: ['--disable-dev-shm-usage', '--disable-gpu']
  });
  try {
    const context = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1 });
    const page = await context.newPage();
    const consoleErrors = [], pageErrors = [], failedRequests = [];
    page.on('console', msg => { if (msg.type() === 'error') consoleErrors.push(msg.text().slice(0, 300)); });
    page.on('pageerror', err => pageErrors.push(String(err.message).slice(0, 300)));
    page.on('requestfailed', req => failedRequests.push((req.url() || '').slice(0, 200)));
    await page.addInitScript(() => {
      window.__webxPerf = { lcp: null, cls: 0 };
      try {
        new PerformanceObserver(list => {
          for (const entry of list.getEntries()) window.__webxPerf.lcp = entry.startTime;
        }).observe({ type: 'largest-contentful-paint', buffered: true });
        new PerformanceObserver(list => {
          for (const entry of list.getEntries()) if (!entry.hadRecentInput) window.__webxPerf.cls += entry.value;
        }).observe({ type: 'layout-shift', buffered: true });
      } catch {}
    });
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 20000 });
    await page.waitForTimeout(1200);
    const layout = await page.evaluate(() => {
      const small = [...document.querySelectorAll('a,button,input,select,textarea')]
        .filter(el => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 && (r.width < 24 || r.height < 24); }).length;
      return { scrollWidth: document.documentElement.scrollWidth, innerWidth: window.innerWidth, smallTargets: small, perf: window.__webxPerf || {} };
    });
    return { layout, consoleErrors: [...consoleErrors, ...pageErrors], failedRequests };
  } finally {
    await browser.close();
  }
}

module.exports = async ({ url, check: k, metrics }) => {
  if (config.browser !== 'playwright') {
    metrics.unavailable = metrics.unavailable || [];
    metrics.unavailable.push('Browser-based viewport, console and Core Web Vitals measurements');
    unavailable(k, 'WEBX_BROWSER is off; no browser engine is configured.');
    return;
  }
  let result;
  try { result = await collect(url); }
  catch (error) {
    unavailable(k, 'Browser measurement failed: ' + error.message.slice(0, 200));
    return;
  }
  const { layout } = result;
  metrics.browser = {
    viewport: '390x844',
    scrollWidth: layout.scrollWidth,
    innerWidth: layout.innerWidth,
    smallTargets: layout.smallTargets,
    lcpMs: layout.perf.lcp === null ? null : Math.round(layout.perf.lcp),
    cls: typeof layout.perf.cls === 'number' ? Number(layout.perf.cls.toFixed(3)) : null,
    consoleErrors: result.consoleErrors.slice(0, 10),
    failedRequests: result.failedRequests.slice(0, 10)
  };
  k('Mobile', 'Rendered page fits a 390px viewport', layout.scrollWidth <= layout.innerWidth + 1, 'high',
    'Horizontal scrolling on a phone makes a site hard to use.',
    'Remove fixed widths and ensure containers can shrink.', `document width ${layout.scrollWidth}px vs viewport ${layout.innerWidth}px`, { evidence: `${layout.scrollWidth}px / ${layout.innerWidth}px` });
  k('Mobile', 'Tap targets are at least 24px', layout.smallTargets === 0, 'medium',
    'Small controls are difficult to tap accurately on a phone.',
    'Increase padding or height on small interactive elements.', layout.smallTargets + ' small target(s)');
  k('Code Quality', 'No browser console errors', result.consoleErrors.length === 0, 'high',
    'Runtime errors break features that static parsing cannot see.',
    'Fix the reported exception or failed resource.', result.consoleErrors.slice(0, 3).join('; '));
  k('Code Quality', 'No failed network requests while rendering', result.failedRequests.length === 0, 'medium',
    'Failed requests leave images, fonts or scripts missing for real visitors.',
    'Correct the resource URLs or server permissions.', result.failedRequests.slice(0, 3).join('; '));
  const lcp = layout.perf.lcp;
  k('Performance', 'Largest Contentful Paint under 2.5s', typeof lcp === 'number' && lcp < 2500, 'medium',
    'A slow largest paint makes the page feel empty.',
    'Optimise images, fonts and critical rendering paths.', lcp === null || lcp === undefined ? 'LCP not reported by browser' : Math.round(lcp) + ' ms',
    typeof lcp === 'number' ? {} : { status: 'unavailable', evidence: 'Browser did not report LCP.' });
  const cls = layout.perf.cls;
  k('Performance', 'Cumulative Layout Shift under 0.1', typeof cls === 'number' && cls < 0.1, 'medium',
    'Content that jumps while loading causes mis-taps and frustration.',
    'Reserve space for images, ads and late-loading fonts.', typeof cls === 'number' ? String(cls) : 'CLS not reported',
    typeof cls === 'number' ? {} : { status: 'unavailable', evidence: 'Browser did not report CLS.' });
};

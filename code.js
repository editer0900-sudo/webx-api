'use strict';
const vm = require('node:vm');

module.exports = ({ $, res, assets, check: k, metrics }) => {
  const C = 'Code Quality';
  const errors = [];
  k(C, 'HTML5 doctype declared', /^\s*(<!--[\s\S]*?-->\s*)*<!doctype html/i.test(res.text), 'medium', 'Without a doctype browsers use quirks mode and render inconsistently.', 'Start the document with <!DOCTYPE html>.');
  k(C, 'Character encoding declared', $('meta[charset]').length || /charset/i.test(res.headers.get('content-type') || ''), 'medium', 'Missing encoding can garble non-ASCII text.', 'Add <meta charset="utf-8"> near the top of <head>.');
  const ids = {};
  $('[id]').each((_, e) => { ids[e.attribs.id] = (ids[e.attribs.id] || 0) + 1; });
  const dups = Object.keys(ids).filter(i => ids[i] > 1);
  k(C, 'No duplicate id attributes', !dups.length, 'medium', 'Duplicate ids break label association, anchors and JavaScript selectors.', 'Make every id unique.', dups.slice(0, 5).join(', '));
  const dep = $('font,center,marquee,blink,frame,frameset,big,strike,acronym').length;
  k(C, 'No deprecated HTML elements', !dep, 'low', 'Deprecated tags are not part of HTML5 and may stop working.', 'Replace with CSS and semantic elements.', dep + ' element(s)');
  const inlineEvents = $('[onclick],[onmouseover],[onload],[onerror]').length;
  k(C, 'No inline event handler attributes', !inlineEvents, 'medium', 'Inline handlers are blocked by strict Content Security Policy and mix behaviour with markup.', 'Attach listeners from an external script.', inlineEvents + ' handler(s)');
  let badLd = 0;
  $('script[type="application/ld+json"]').each((_, e) => { try { JSON.parse($(e).text()); } catch { badLd++; } });
  k(C, 'Structured data is valid JSON', !badLd, 'low', 'Invalid JSON-LD is ignored by search engines.', 'Validate your JSON-LD blocks.', badLd + ' invalid block(s)',
    $('script[type="application/ld+json"]').length ? {} : { status: 'skip', evidence: 'No JSON-LD present.' });
  const failed = [...assets.css, ...assets.js].filter(a => a.error || a.status >= 400);
  k(C, 'All CSS and JS files load', !failed.length, 'high', 'Missing stylesheets or scripts break styling or functionality.', 'Fix the paths or remove the references.', failed.slice(0, 4).map(a => a.url + ' - ' + (a.error || 'HTTP ' + a.status)).join('; '));
  const cssErr = [];
  const sheets = assets.css.filter(a => a.text).map(a => [a.url, a.text])
    .concat($('style').map((i, e) => [['inline <style> #' + (i + 1), $(e).text()]]).get());
  for (const [name, source] of sheets) {
    const s = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(["'])(?:\\.|(?!\1)[^\\\n])*\1/g, '');
    if (/\/\*/.test(s)) cssErr.push(name + ': unterminated comment');
    else if ((s.match(/{/g) || []).length !== (s.match(/}/g) || []).length) cssErr.push(name + ': unbalanced braces');
  }
  k(C, 'CSS parses cleanly', !cssErr.length, 'medium', 'Unbalanced braces cause browsers to drop the rules that follow.', 'Fix the syntax error and re-run a CSS linter.', cssErr.slice(0, 3).join('; '));
  // Compilation only: vm.Script parses source without ever executing untrusted code.
  const jsErr = [], inline = [];
  $('script:not([src])').each((i, e) => {
    if (!e.attribs.type || /^(text|application)\/(x-)?(java|ecma)script$/i.test(e.attribs.type)) inline.push(['inline script #' + (i + 1), $(e).text()]);
  });
  for (const [name, source] of inline.concat(assets.js.filter(a => a.text).map(a => [a.url, a.text]))) {
    if (!source.trim()) continue;
    try { new vm.Script(source, { filename: name }); }
    catch (error) {
      if (error instanceof SyntaxError) { jsErr.push(name + ': ' + error.message); errors.push(name + ': ' + error.message); }
    }
  }
  k(C, 'JavaScript has no syntax errors', !jsErr.length, 'high', 'A syntax error stops the entire script, so features silently fail.', 'Fix the reported error; add a linter (ESLint) to your build.', jsErr.slice(0, 3).join('; '));
  k(C, 'No failed asset downloads', !failed.length, 'medium', 'Failed resources appear as browser network errors.', 'Check the resource URLs and server configuration.', failed.length + ' failed resource(s)',
    failed.length ? {} : { status: 'skip', evidence: 'Every referenced asset loaded.' });
  metrics.errors = errors;
};

'use strict';

function parseColor(value) {
  const s = String(value || '').trim().toLowerCase();
  let m = /^#([0-9a-f]{3})$/.exec(s);
  if (m) return m[1].split('').map(c => parseInt(c + c, 16));
  m = /^#([0-9a-f]{6})$/.exec(s);
  if (m) return [0, 2, 4].map(i => parseInt(m[1].slice(i, i + 2), 16));
  m = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/.exec(s);
  if (m) return [Number(m[1]), Number(m[2]), Number(m[3])];
  return null;
}

function luminance(rgb) {
  const channels = rgb.map(v => {
    const c = v / 255;
    return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

function contrast(foreground, background) {
  const a = luminance(foreground), b = luminance(background);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

module.exports = ({ $, check: k, metrics }) => {
  const A = 'Accessibility', txt = e => $(e).text().trim();
  const titleText = txt('title');
  k(A, 'Page has a <title>', titleText, 'high', 'The title names the browser tab and is the first thing a screen reader announces.', 'Add a unique, descriptive <title> to <head>.', '', { criterion: '2.4.2 Page Titled' });
  const lang = $('html').attr('lang');
  k(A, '<html> declares a language', lang, 'high', 'Screen readers need the language to pronounce content correctly.', 'Add lang="en" (or your language code) to <html>.', '', { criterion: '3.1.1 Language of Page' });
  const images = $('img').length;
  const noAlt = $('img').filter((_, e) => e.attribs.alt === undefined).length;
  k(A, 'Images have alt text', !noAlt, 'high', 'Blind users get no description of images without an alt attribute.', 'Add alt text to every <img>; use alt="" for purely decorative images.', noAlt + ' image(s) without alt', { criterion: '1.1.1 Non-text Content' });
  const unlabeled = $('input,select,textarea').filter((_, e) => {
    const t = (e.attribs.type || '').toLowerCase(); if (['hidden', 'submit', 'button', 'image', 'reset'].includes(t)) return false;
    const id = e.attribs.id;
    return !(e.attribs['aria-label'] || e.attribs['aria-labelledby'] || e.attribs.title || (id && $('label').filter((_, l) => l.attribs.for === id).length) || $(e).closest('label').length);
  }).length;
  k(A, 'Form fields have labels', !unlabeled, 'high', 'Without labels, assistive tech cannot tell users what to type, and tap targets are smaller.', 'Associate each field with a <label for="id"> or add aria-label.', unlabeled + ' unlabeled field(s)', { criterion: '3.3.2 Labels or Instructions' });
  const noName = $('button').filter((_, e) => !txt(e) && !e.attribs['aria-label'] && !e.attribs['aria-labelledby'] && !e.attribs.title && !$(e).find('img[alt]:not([alt=""])').length).length;
  k(A, 'Buttons have accessible names', !noName, 'high', 'Icon-only buttons without a name are announced simply as "button".', 'Add visible text or aria-label to each button.', noName + ' unnamed button(s)', { criterion: '4.1.2 Name, Role, Value' });
  const emptyLinks = $('a[href]').filter((_, e) => !txt(e) && !e.attribs['aria-label'] && !e.attribs.title && !$(e).find('img[alt]:not([alt=""])').length && !$(e).find('svg title').length).length;
  k(A, 'Links have discernible text', !emptyLinks, 'medium', 'Empty links are announced as just "link", so users cannot tell where they go.', 'Give each link text, an aria-label, or an image with alt text.', emptyLinks + ' empty link(s)', { criterion: '2.4.4 Link Purpose (In Context)' });
  const vague = $('a[href]').filter((_, e) => /^(click here|here|read more|more|link)$/i.test(txt(e))).length;
  k(A, 'Link text is descriptive', !vague, 'low', 'Screen reader users often browse a list of links; "click here" gives no context.', 'Use text that describes the destination.', vague + ' vague link(s)', { criterion: '2.4.4 Link Purpose (In Context)' });
  const h1 = $('h1').length;
  k(A, 'Exactly one <h1>', h1 === 1, 'medium', 'The h1 identifies the main topic of the page for navigation and SEO.', 'Use a single <h1> describing the page.', h1 + ' h1 element(s)', { criterion: '1.3.1 Info and Relationships' });
  let prev = 0, skips = 0;
  $('h1,h2,h3,h4,h5,h6').each((_, e) => { const level = Number(e.tagName[1]); if (prev && level > prev + 1) skips++; prev = level; });
  k(A, 'Heading levels do not skip', !skips, 'low', 'Skipped heading levels break the outline screen reader users navigate by.', 'Nest headings in order (h2 under h1, h3 under h2).', skips + ' skipped level(s)', { criterion: '1.3.1 Info and Relationships' });
  const mainLandmark = $('main,[role=main]').length;
  k(A, 'Main landmark present', mainLandmark, 'medium', 'Landmarks let keyboard and screen reader users jump straight to content.', 'Wrap the primary content in <main>.', '', { criterion: '1.3.1 Info and Relationships' });
  const posTab = $('[tabindex]').filter((_, e) => Number(e.attribs.tabindex) > 0).length;
  k(A, 'No positive tabindex values', !posTab, 'low', 'Positive tabindex overrides natural order and confuses keyboard navigation.', 'Use tabindex="0" or "-1" only.', posTab + ' element(s)', { criterion: '2.4.3 Focus Order' });

  const ids = new Set($('[id]').map((_, e) => e.attribs.id).get());
  const brokenRefs = $('[aria-labelledby],[aria-describedby]').filter((_, e) => {
    return String(e.attribs['aria-labelledby'] || '' ).split(/\s+/)
      .concat(String(e.attribs['aria-describedby'] || '').split(/\s+/))
      .filter(Boolean).some(id => !ids.has(id));
  }).length;
  k(A, 'ARIA references resolve to real elements', !brokenRefs, 'medium', 'A broken aria-labelledby leaves a control without an accessible name.', 'Fix the id in the ARIA reference.', brokenRefs + ' broken reference(s)', { criterion: '4.1.2 Name, Role, Value' });

  const hiddenFocusable = $('a[href],button,input,select,textarea').filter((_, e) => e.attribs.tabindex === '-1').length;
  k(A, 'Controls remain keyboard reachable', !hiddenFocusable, 'medium', 'tabindex="-1" removes a control from keyboard navigation.', 'Remove tabindex="-1" from interactive controls.', hiddenFocusable + ' control(s)', { criterion: '2.1.1 Keyboard' });

  const frames = $('iframe').length;
  const untitled = $('iframe').filter((_, e) => !e.attribs.title).length;
  k(A, 'Frames have titles', !untitled, 'low', 'Untitled frames are announced as "frame" with no indication of their content.', 'Add a title attribute to each iframe.', untitled + ' of ' + frames + ' frame(s)',
    frames ? { criterion: '4.1.2 Name, Role, Value' } : { status: 'skip', evidence: 'No frames on the page.', criterion: '4.1.2 Name, Role, Value' });

  const contrasts = [];
  $('[style]').each((_, e) => {
    const style = String(e.attribs.style || '');
    const fg = /(?:^|;)\s*color\s*:\s*([^;]+)/i.exec(style);
    const bg = /(?:^|;)\s*background(?:-color)?\s*:\s*([^;]+)/i.exec(style);
    if (!fg || !bg) return;
    const a = parseColor(fg[1]), b = parseColor(bg[1]);
    if (!a || !b || !txt(e)) return;
    contrasts.push(Math.round(contrast(a, b) * 100) / 100);
  });
  if (!contrasts.length) {
    k(A, 'Inline text colour has sufficient contrast', false, 'medium', 'Low contrast text is unreadable for many users.', 'Check colours with a contrast tool.', 'No inline colour pairs were available to measure.', { status: 'skip', evidence: 'Only inline colour declarations can be measured without rendering.', criterion: '1.4.3 Contrast (Minimum)' });
  } else {
    const failing = contrasts.filter(r => r < 4.5);
    k(A, 'Inline text colour has sufficient contrast', !failing.length, 'medium', 'Low contrast text is unreadable for many users.', 'Increase the contrast ratio to at least 4.5:1.', 'Lowest measured ratio ' + Math.min(...contrasts) + ':1', { criterion: '1.4.3 Contrast (Minimum)' });
  }

  if (metrics) {
    metrics.a11y = {
      title: Boolean(titleText),
      language: lang || null,
      images: { total: images, missingAlt: noAlt },
      unlabeledFields: unlabeled,
      unnamedButtons: noName,
      emptyLinks,
      vagueLinks: vague,
      headings: { h1, skippedLevels: skips },
      mainLandmark: Boolean(mainLandmark),
      positiveTabindex: posTab,
      brokenAriaRefs: brokenRefs,
      hiddenFocusable,
      frames: { total: frames, untitled },
      contrast: {
        measured: contrasts.length,
        failing: contrasts.length ? contrasts.filter(r => r < 4.5).length : 0,
        lowest: contrasts.length ? Math.min(...contrasts) : null
      },
      criterionNote: 'WCAG criterion labels are informational references; these static checks do not establish compliance.',
      method: 'static-analysis'
    };
  }
};

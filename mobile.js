'use strict';
module.exports = ({ $, assets, check: k, metrics }) => {
  const M = 'Mobile', vp = ($('meta[name=viewport]').attr('content') || '').toLowerCase();
  k(M, 'Viewport meta tag configured', /width\s*=\s*device-width/.test(vp), 'high', 'Without it phones render a zoomed-out desktop layout.', 'Add <meta name="viewport" content="width=device-width, initial-scale=1">.', vp || 'no viewport tag');
  k(M, 'Pinch-zoom is not disabled', !/user-scalable\s*=\s*(no|0)|maximum-scale\s*=\s*1(\.0)?(\D|$)/.test(vp), 'medium', 'Blocking zoom makes the site unusable for low-vision users.', 'Remove user-scalable=no and maximum-scale=1.');
  const css = assets.css.map(a => a.text || '').join('\n') + $('style').text();
  const mq = (css.match(/@media[^{]*\b(max|min)-width/gi) || []).length;
  k(M, 'Responsive CSS present', mq > 0 || /@container|clamp\(|auto-(fit|fill)/.test(css), 'high', 'No breakpoints or fluid layout rules were found, so the layout likely will not adapt to small screens.', 'Add media queries (or fluid grid/flex layouts) for phone and tablet widths.', mq + ' width-based media queries');
  const wide = $('[style]').filter((_, e) => { const m = /(?:^|;)\s*width\s*:\s*(\d+)px/i.exec(e.attribs.style); return m && Number(m[1]) > 480; }).length + $('table[width],div[width],section[width]').filter((_, e) => parseInt(e.attribs.width, 10) > 480).length;
  k(M, 'No fixed wide elements', !wide, 'medium', 'Fixed pixel widths over ~480px cause horizontal scrolling on phones.', 'Use max-width:100% and relative units instead of fixed pixel widths.', wide + ' element(s)');
  const imgs = $('img').length, resp = $('img[srcset],picture').length;
  k(M, 'Responsive images used', imgs < 4 || resp > 0, 'low', 'Serving full-size images to phones wastes data and slows loading.', 'Use srcset/sizes or <picture> for larger images.', imgs + ' images, ' + resp + ' responsive');
  const tinyFonts = (css.match(/font-size\s*:\s*(\d+)px/gi) || []).map(m => Number(/(\d+)px/.exec(m)[1])).filter(n => n > 0 && n < 10);
  k(M, 'No unreadably small font declarations', !tinyFonts.length, 'low', 'Text below 10px is hard to read on a phone.', 'Use at least 12px for body text and scale with rem.', tinyFonts.slice(0, 5).join('px, ') + (tinyFonts.length ? 'px' : ''),
    css ? {} : { status: 'skip', evidence: 'No CSS was available to inspect.' });
  const tables = $('table').length;
  k(M, 'Tables are not the primary layout', tables === 0, 'low', 'Layout tables rarely reflow and are difficult on small screens.', 'Use CSS grid or flexbox for layout.', tables + ' table(s)',
    tables ? {} : { status: 'skip', evidence: 'No tables found.' });

  const breakpoints = [...new Set((css.match(/\b(?:max|min)-width\s*:\s*\d+(?:\.\d+)?px/gi) || [])
    .map(value => Number(/\d+(?:\.\d+)?/.exec(value)[0])))].sort((a, b) => a - b).slice(0, 20);
  const cssWide = (css.match(/(?:^|[;{])\s*width\s*:\s*(\d+)px/gi) || [])
    .map(rule => Number(/(\d+)px/i.exec(rule)[1])).filter(value => value > 480).length;
  if (metrics) {
    metrics.mobile = {
      viewport: {
        raw: String($('meta[name=viewport]').attr('content') || '').slice(0, 300),
        deviceWidth: /width\s*=\s*device-width/.test(vp),
        zoomDisabled: /user-scalable\s*=\s*(no|0)|maximum-scale\s*=\s*1(\.0)?(\D|$)/.test(vp)
      },
      breakpoints,
      breakpointCount: mq,
      fluidLayoutSignals: /@container|clamp\(|auto-(fit|fill)/.test(css),
      overflowSignals: {
        fixedWideElements: wide,
        wideCssDeclarations: cssWide,
        total: wide + cssWide
      },
      smallFontCount: tinyFonts.length,
      fixedWidthCount: wide + cssWide,
      method: 'static-analysis',
      deviceRendering: metrics.browser && metrics.browser.viewport ? 'browser check available' : 'not performed',
      note: 'No device rendering was performed by this check. Rendered viewport and tap-target results come from the optional browser check when it is available.'
    };
  }
};

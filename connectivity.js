'use strict';
module.exports = ({ res, check: k, metrics }) => {
  const R = 'Reliability';
  metrics.connection = {
    status: res.status,
    statusText: res.statusText,
    ttfb: res.ttfb,
    total: res.total,
    redirects: res.hops,
    resolvedAddress: res.address,
    truncated: res.truncated
  };
  k(R, 'Domain resolved to a routable address', Boolean(res.address), 'high',
    'A site that cannot be resolved cannot be reached by visitors.',
    'Check DNS records and domain expiry.', res.address || 'resolution failed');
  k(R, 'Server returned a successful response', res.status >= 200 && res.status < 400, 'high',
    'An error status means visitors cannot see the intended page.',
    'Fix the server error or restore the missing page.', 'HTTP ' + res.status + ' ' + (res.statusText || ''));
  k(R, 'Entry URL has no long redirect chain', res.hops <= 1, 'medium',
    'Every redirect adds a round trip before content can start.',
    'Point incoming links at the final destination.', res.hops + ' redirect(s) followed');
  k(R, 'Response stayed within the scan size limit', !res.truncated, 'medium',
    'A truncated document cannot be analysed reliably.',
    'Reduce the page size or stream content in smaller documents.', res.truncated ? 'Document exceeded the byte limit' : 'complete document');
  k(R, 'Connection completed promptly', res.total < 8000, 'medium',
    'Slow delivery increases abandonment on mobile networks.',
    'Use compression, caching and a content delivery network.', res.total + ' ms total');
};

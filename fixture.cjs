'use strict';
// Tiny local fixture site used by integration tests. Only runs with WEBX_ALLOW_PRIVATE=1.
const http = require('node:http');

const PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fixture site</title>
<style>body{font-size:16px;max-width:40rem;margin:auto}@media(max-width:600px){body{padding:1rem}}</style>
</head>
<body>
<main>
<h1>Fixture site</h1>
<img src="/logo.png" alt="Fixture logo" width="100" height="40">
<a href="/about">About</a>
<a href="/missing">Broken internal link</a>
<a href="#nowhere">Broken anchor</a>
<form><label for="q">Search</label><input id="q" type="search"></form>
</main>
</body>
</html>`;

const ABOUT = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>About fixture</title></head><body><main><h1>About</h1><a href="/">Home</a></main></body></html>`;

const CHANGING = [
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Change baseline</title><style>.old{color:#111}</style><script>ignored()</script></head><body><main><p>alpha beta gamma delta epsilon</p></main></body></html>`,
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Change updated</title><style>.new{color:#222}</style><script>ignored()</script></head><body><main><p>alpha beta zeta eta theta</p></main></body></html>`
];

let variant = 1;

function setVariant(value) {
  variant = Number(value) === 2 ? 2 : 1;
}

function create() {
  return http.createServer((req, res) => {
    if (req.url === '/changing') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      return res.end(CHANGING[variant - 1]);
    }
    if (req.url === '/sitemap.xml') {
      res.writeHead(200, { 'content-type': 'application/xml' });
      return res.end('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>http://127.0.0.1:3411/</loc></url></urlset>');
    }
    if (req.url === '/') {
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'content-encoding': 'gzip',
        'cache-control': 'public, max-age=60',
        'strict-transport-security': 'max-age=31536000',
        'content-security-policy': "default-src 'self'",
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer'
      });
      return res.end(PAGE);
    }
    if (req.url === '/about') {
      res.writeHead(200, { 'content-type': 'text/html' });
      return res.end(ABOUT);
    }
    if (req.url === '/logo.png') {
      res.writeHead(200, { 'content-type': 'image/png' });
      return res.end(Buffer.from('89504e470d0a1a0a', 'hex'));
    }
    if (req.url === '/robots.txt') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      return res.end('User-agent: *\nDisallow: /private\n');
    }
    if (req.url === '/.env' || req.url === '/.git/config') {
      res.writeHead(404, { 'content-type': 'text/plain' });
      return res.end('not found');
    }
    res.writeHead(404, { 'content-type': 'text/html' });
    res.end('<!doctype html><title>Not found</title><h1>Not found</h1>');
  });
}

module.exports = { create, setVariant };

if (require.main === module) {
  const port = Number(process.argv[2]) || 3411;
  create().listen(port, '127.0.0.1', () => console.log('fixture on ' + port));
}

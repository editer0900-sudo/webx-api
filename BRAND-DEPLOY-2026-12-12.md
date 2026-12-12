# WEBX TEST AI — Logo deployment record

Date: 2026-12-12
Scope: static frontend branding only. No backend, Render, authentication,
scanner, PDF or Phase 1 security change was deployed.

Live frontend version: `2.0.2-logo`
Live entry points updated: `https://webxtestai.xo.je/` and
`https://webxtestai.xo.je/webx-test-ai/`

## Uploaded files

The same files were written to `/htdocs/` and `/htdocs/webx-test-ai/`.

| File | Bytes | SHA-256 |
|---|---:|---|
| `index.html` | 46680 | `6c7d8943b99e854359091775ae0bc2007d163e21376a182d68213449f1efc5a6` |
| `style.css` | 91888 | `fae9bd4381254b10244361308c143588aac41280012885243d88023bccc2f1d9` |
| `support.html` | 2421 | `d4d16166767c042ebf059ef6cafe8542daae826329560bb47c80a05138dd8a04` |
| `favicon.svg` | 1010 | `214d3f43fedcb3253ce040fcebc4fd396472285f0a2c0939ebb047b9e24f025f` |
| `favicon-32.png` | 1649 | `803589751421eb38ee592b45374ad3c0e8b9516162c5a5cb100551223a947528` |
| `apple-touch-icon.png` | 13158 | `c92fc6951310f706b455d8261576933cee4b3276e53022d00ea578647ae8f075` |
| `brand/webx-mark.svg` | 1174 | `ddb822e12ec36000aca4a0924663e43036ac370f1a7bf988bdd099d03d3281b3` |
| `brand/webx-mark-512.png` | 29451 | `df1f28e3970c1db58be0667adfbcfeedabe9433141ba40bdc81a15f6e4149f88` |

The three HTML/CSS files are the pre-Phase-1 3D build from commit `7792c1d`
with only the logo, favicon and cache-version changes applied. `app.js`,
`webx-boot.js`, `config.js`, `firebase-auth.js`, `.htaccess` and the backend
were not modified.

## Backups

Pre-change live files are stored under `backups/live-logo-20261212/root/` and
`backups/live-logo-20261212/app/`:

| File | Bytes | SHA-256 |
|---|---:|---|
| `index.html` | 47593 | `d61219aafffb3a396f3e3a8b9c5575d5a6e31e629c4741f9edcba9b815d3be96` |
| `style.css` | 91649 | `c43a3f9531f77adc839e276c47a531e75d46c2c63a9114251a6de6c848583677` |
| `support.html` | 2586 | `354edaeca5b61ae9e510136b2ac2cce09d9aa4779859f1206ce4acb5e78fc75e` |
| `webx-boot.js` | 2879 | `a4ef36db726dc6f0661b24f5bec5622474d44766edd2ffcb891a56dcd3817025` |
| `app.js` | 121346 | `ea54dd78641d5e9b41f9349105948fab62e8ce5e7fa00ca584a1f6437bfea2b6` |

No live file was deleted. The favicon and brand files did not exist before this
deployment; the copies under `backups/live-logo-20261212/root/` for
`favicon.svg` and `favicon-32.png` are first-attempt copies, not original live
assets. The exact three uploaded HTML/CSS files are kept in
`backups/live-logo-20261212/deployed/`.

## Verification

- FTP retrieval matched the uploaded bytes exactly for `index.html`,
  `style.css`, `support.html` and both SVG files, at both roots.
- InfinityFree re-encodes PNGs server-side. Decoded images were compared
  instead of raw bytes:
  - `favicon-32.png`: same 32×32 RGBA image, 24 pixels differ by at most 1.
  - `apple-touch-icon.png`: 180×180, zero pixel difference.
  - `webx-mark-512.png`: 512×512, at most 1 per channel.
- Live HTTP checks were run after solving InfinityFree's JavaScript anti-bot
  challenge. The root and `/webx-test-ai/` documents were both 46680 bytes and
  byte-identical to the uploaded `index.html`. `style.css` and both SVG files
  matched exactly; both touch icons were pixel-identical to the local files.
- `app.js` and `webx-boot.js` still match their pre-change hashes at both
  roots, confirming no JavaScript change slipped into the upload.
- The uploader now excludes `backups/` so future deploys cannot publish local
  archive files.

## Rollback

1. Upload the five files from `backups/live-logo-20261212/root/` back to
   `/htdocs/` and `/htdocs/webx-test-ai/`.
2. Restoring `index.html`, `support.html` and `style.css` removes every
   reference to the new brand files.
3. The new `favicon*.png`, `favicon.svg`, `apple-touch-icon.png` and `brand/`
   files become unreferenced. They can stay in place, or be removed later with
   explicit approval.

## Notes

- The live site does not include the Phase 1 Domains view, verified-email gate,
  domain-proof APIs or the new security headers. Those remain local at
  `2.2.0-logo`.
- InfinityFree serves an 843-byte JavaScript challenge to plain HTTP clients
  requesting HTML; static SVG/PNG assets are returned directly.

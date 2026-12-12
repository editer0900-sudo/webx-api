#!/usr/bin/env python3
"""One-command FTP mirror for WEBX TEST AI.

Credentials are read from the environment or from a local `.env.deploy` file.
The file is excluded from uploads and must never be committed.

Usage:
  npm run deploy
  npm run deploy:check
  python3 scripts/upload-hosting.py --verify-only

Optional environment:
  FTP_HOST, FTP_USER, FTP_PASS
  FTP_REMOTE_DIR   remote app directory (default /htdocs/webx-test-ai)
  FTP_WEB_ROOT     remote web root for frontend entry files (default /htdocs)
  WEBX_LOCAL_DIR   local project directory
"""
import argparse
import ftplib
import os
import time
from pathlib import Path

DEFAULT_LOCAL = Path('/storage/emulated/0/ai/webx-test-ai')


def load_env_file(path):
    if not path.is_file():
        return
    for raw in path.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value


PRIVATE_ENV = Path(os.environ.get(
    'WEBX_DEPLOY_ENV',
    str(Path.home() / '.config' / 'webx' / 'deploy.env')
))
load_env_file(PRIVATE_ENV)
load_env_file(DEFAULT_LOCAL / '.env.deploy')
LOCAL = Path(os.environ.get('WEBX_LOCAL_DIR', str(DEFAULT_LOCAL)))
load_env_file(LOCAL / '.env.deploy')

HOST = os.environ.get('FTP_HOST', '').strip()
USER = os.environ.get('FTP_USER', '').strip()
PASSWORD = os.environ.get('FTP_PASS', '')
REMOTE_BASE = os.environ.get('FTP_REMOTE_DIR', '/htdocs/webx-test-ai').rstrip('/')
WEB_ROOT = os.environ.get('FTP_WEB_ROOT', '/htdocs').rstrip('/')
BATCH_SIZE = 40
EXCLUDED_TOP = {'data', 'data-test', 'data-test-restart', 'data-test-gate', 'data-test-providers', 'data-test-providers-api', 'node_modules', '.git', '__pycache__', 'backups', 'tests', 'docs', 'firebase', 'auth'}


def excluded(rel):
    parts = rel.split('/')
    if parts[0] in EXCLUDED_TOP:
        return True
    # Real OAuth credentials are uploaded separately and never mirrored from the repo.
    if rel == 'auth/config.php':
        return True
    # The callback is deployed once at the registered web-root URL only.
    if rel == 'oauth-callback.php':
        return True
    name = parts[-1]
    if name.startswith('.env') or name.endswith('.local') or name.endswith('.log'):
        return True
    if name in ('.gitignore', '.DS_Store', 'firebase.json', '.firebaserc'):
        return True
    if rel.startswith('scripts/__pycache__/'):
        return True
    return False


def local_entries():
    entries = []
    for root, dirs, files in os.walk(LOCAL):
        dirs[:] = sorted(name for name in dirs if name not in EXCLUDED_TOP)
        for name in sorted(files):
            path = Path(root) / name
            if path.is_symlink():
                continue
            rel = path.relative_to(LOCAL).as_posix()
            if excluded(rel):
                continue
            entries.append((path, rel, REMOTE_BASE + '/' + rel, rel))
    extras = [
        ('.htaccess', '.htaccess', '@root:.htaccess'),
        ('public/index.html', 'index.html', '@root:index.html'),
        ('public/style.css', 'style.css', '@root:style.css'),
        ('public/app.js', 'app.js', '@root:app.js'),
        ('public/config.js', 'config.js', '@root:config.js'),
        ('public/support.html', 'support.html', '@root:support.html'),
        ('public/firebase-auth.js', 'firebase-auth.js', '@root:firebase-auth.js'),
        ('public/webx-3d.js', 'webx-3d.js', '@root:webx-3d.js'),
        ('public/webx-boot.js', 'webx-boot.js', '@root:webx-boot.js'),
        ('oauth-callback.php', 'oauth-callback.php', '@root:oauth-callback.php')
    ]
    # The Google endpoints use absolute /auth/* URLs, so they must sit at the
    # web root even when the SPA is also served from /webx-test-ai/.
    for name in ('start.php', 'callback.php', 'me.php', 'logout.php', 'bootstrap.php', '.htaccess'):
        path = LOCAL / 'auth' / name
        if path.is_file():
            extras.append((str(path.relative_to(LOCAL)), 'auth/' + name, '@root:auth/' + name))
    # Keep the /webx-test-ai/ mirror on the same build as the web root.
    for name in ('index.html', 'style.css', 'app.js', 'config.js', 'support.html', 'firebase-auth.js', 'webx-3d.js', 'webx-boot.js'):
        extras.append(('public/' + name, name, '@app:' + name))
    # Vendored Three.js and GSAP load from the same relative path at both the
    # web root and the /webx-test-ai/ mirror.
    vendor_dir = LOCAL / 'public' / 'vendor'
    if vendor_dir.is_dir():
        for path in sorted(vendor_dir.rglob('*')):
            if not path.is_file() or path.is_symlink():
                continue
            rel = path.relative_to(vendor_dir).as_posix()
            src = path.relative_to(LOCAL).as_posix()
            extras.append((src, 'vendor/' + rel, '@root:vendor/' + rel))
            extras.append((src, 'vendor/' + rel, '@app:vendor/' + rel))
    # The web-root entry files and the /webx-test-ai/ mirror load the same local fonts.
    font_dir = LOCAL / 'public' / 'fonts'
    if font_dir.is_dir():
        for font in sorted(font_dir.glob('*.woff2')):
            rel = str(font.relative_to(LOCAL))
            extras.append((rel, 'fonts/' + font.name, '@root:fonts/' + font.name))
            extras.append((rel, 'fonts/' + font.name, '@app:fonts/' + font.name))
    # Brand marks and favicons load from the same relative path at both entry points.
    for name in ('favicon.svg', 'favicon-32.png', 'apple-touch-icon.png'):
        rel = 'public/' + name
        extras.append((rel, name, '@root:' + name))
        extras.append((rel, name, '@app:' + name))
    brand_dir = LOCAL / 'public' / 'brand'
    if brand_dir.is_dir():
        for path in sorted(brand_dir.rglob('*')):
            if not path.is_file() or path.is_symlink():
                continue
            rel = path.relative_to(brand_dir).as_posix()
            src = path.relative_to(LOCAL).as_posix()
            extras.append((src, 'brand/' + rel, '@root:brand/' + rel))
            extras.append((src, 'brand/' + rel, '@app:brand/' + rel))
    for src, dest, key in extras:
        path = LOCAL / src
        if path.is_file():
            base = REMOTE_BASE if key.startswith('@app:') else WEB_ROOT
            entries.append((path, dest, base + '/' + dest, key))
    return entries


class Session:
    def __init__(self):
        self.ftp = ftplib.FTP(HOST, timeout=30)
        self.ftp.login(USER, PASSWORD)
        self.ftp.set_pasv(True)
        self.dirs = set()

    def close(self):
        try:
            self.ftp.quit()
        except Exception:
            try:
                self.ftp.close()
            except Exception:
                pass

    def _ensure(self, path):
        parts = [part for part in path.split('/') if part]
        self.ftp.cwd('/')
        for part in parts:
            try:
                self.ftp.cwd(part)
            except ftplib.error_perm:
                self.ftp.mkd(part)
                self.ftp.cwd(part)

    def ensure_parent(self, remote_abs):
        parent = remote_abs.rsplit('/', 1)[0]
        if parent in self.dirs or parent == '/':
            return
        self._ensure(parent)
        self.dirs.add(parent)

    def upload(self, local_path, remote_abs):
        self.ensure_parent(remote_abs)
        with local_path.open('rb') as handle:
            self.ftp.storbinary('STOR ' + remote_abs, handle)

    def size(self, remote_abs):
        return self.ftp.size(remote_abs)


def connect_with_retry():
    delay = 1
    for attempt in range(1, 7):
        try:
            return Session()
        except Exception as error:
            print('connect failed ({}): {}'.format(attempt, error), flush=True)
            time.sleep(delay)
            delay = min(delay * 2, 8)
    raise SystemExit('could not connect to FTP host')


def check_config():
    missing = [name for name, value in (
        ('FTP_HOST', HOST), ('FTP_USER', USER), ('FTP_PASS', PASSWORD)
    ) if not value]
    if missing:
        raise SystemExit(
            'Missing ' + ', '.join(missing) + '. Create .env.deploy from '
            '.env.deploy.example or export the variables before deploying.'
        )


def verify(entries):
    print('verifying remote sizes...', flush=True)
    mismatches = []
    session = connect_with_retry()
    for number, (local_path, _, remote_abs, _) in enumerate(entries, 1):
        try:
            if number % BATCH_SIZE == 1 and number > 1:
                session.close()
                session = connect_with_retry()
            expected = local_path.stat().st_size
            actual = session.size(remote_abs)
            if actual != expected:
                mismatches.append((remote_abs, expected, actual))
        except Exception as error:
            mismatches.append((remote_abs, 'error', str(error)))
    session.close()
    if mismatches:
        print('verification mismatches: {}'.format(len(mismatches)), flush=True)
        for row in mismatches[:30]:
            print(row, flush=True)
        raise SystemExit(1)
    print('remote verification passed: {} files'.format(len(entries)), flush=True)


def upload(entries):
    print('uploading {} files...'.format(len(entries)), flush=True)
    session = connect_with_retry()
    in_batch = 0
    retries = 0
    for index, (local_path, _, remote_abs, _) in enumerate(entries, 1):
        while True:
            try:
                if in_batch >= BATCH_SIZE:
                    session.close()
                    session = connect_with_retry()
                    in_batch = 0
                session.upload(local_path, remote_abs)
                in_batch += 1
                retries = 0
                if index % 100 == 0:
                    print('uploaded {}/{}'.format(index, len(entries)), flush=True)
                break
            except Exception as error:
                print('retrying {}: {}'.format(remote_abs, error), flush=True)
                session.close()
                session = connect_with_retry()
                retries += 1
                if retries > 5:
                    raise SystemExit('too many failures on ' + remote_abs)
                time.sleep(min(retries, 3))
    session.close()
    print('upload complete: {} files'.format(len(entries)), flush=True)


def main():
    parser = argparse.ArgumentParser(description='Upload WEBX TEST AI to InfinityFree/cPanel over FTP.')
    parser.add_argument('--dry-run', action='store_true', help='list files without connecting')
    parser.add_argument('--verify-only', action='store_true', help='verify remote sizes without uploading')
    args = parser.parse_args()

    if not LOCAL.is_dir():
        raise SystemExit('Local project folder not found: ' + str(LOCAL))
    entries = local_entries()
    print('local files: {} | remote: {}'.format(len(entries), REMOTE_BASE), flush=True)
    if args.dry_run:
        for local_path, rel, remote_abs, _ in entries:
            print('{} -> {}'.format(rel, remote_abs))
        return
    check_config()
    if not args.verify_only:
        upload(entries)
    verify(entries)


if __name__ == '__main__':
    main()

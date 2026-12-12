'use strict';
(function () {
  const $ = selector => document.querySelector(selector);
  const $$ = selector => [...document.querySelectorAll(selector)];
  const esc = value => String(value ?? '').replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
  const cap = value => String(value || '').replace(/^./, char => char.toUpperCase());
  const reducedMotion = () => typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const hostOf = value => { try { return new URL(value).hostname; } catch { return String(value || 'target').slice(0, 120); } };

  // The frontend may be served by static hosting while the Node scanner runs
  // on a separate origin. config.js sets that origin at deploy time; an empty
  // value keeps the original same-origin /api behaviour.
  function resolveApiBase() {
    const raw = String((window.WEBX_CONFIG && window.WEBX_CONFIG.apiBase) || '').trim();
    if (!raw) return '';
    try {
      const url = new URL(raw, location.href);
      if (url.protocol !== 'https:' && url.protocol !== 'http:') return '';
      const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
      if (location.protocol === 'https:' && url.protocol !== 'https:' && !loopback) return '';
      return url.href.replace(/\/+$/, '');
    } catch {
      return '';
    }
  }
  const API_BASE = resolveApiBase();
  const apiUrl = path => API_BASE + '/api' + path;
  if (String((window.WEBX_CONFIG && window.WEBX_CONFIG.apiBase) || '').trim() && !API_BASE) {
    console.warn('WEBX_CONFIG.apiBase is not a usable HTTP(S) URL. Falling back to same-origin /api.');
  }

  const state = {
    session: null,
    health: null,
    history: [],
    settings: null,
    current: null,
    filter: 'all',
    jobId: null,
    pollTimer: null,
    pollFailures: 0,
    ticker: null,
    started: 0,
    lastUrl: '',
    token: sessionStorage.getItem('webx.token') || '',
    currentView: null,
    monitors: [],
    selectedMonitor: null,
    links: { all: [], query: '', type: 'all', status: 'all', source: 'all' },
    historyQuery: '',
    historySort: 'newest',
    historySelection: [],
    compareJobPath: null,
    compareAttempts: 0,
    compareTimer: null,
    adGatePending: null,
    adGateReturnFocus: null,
    adGateBypass: false,
    googleUser: null,
    firebaseUser: null,
    firebaseAvailable: false,
    account: null,
    aiConfigured: false,
    sessionInfo: null,
    authMode: 'signin',
    authBusy: false,
    authNotice: undefined,
    pendingView: null,
    providers: null,
    domains: [],
    domainPolicy: null,
    providerBusy: null,
    activityTimer: null,
    sessionExpiring: false,
    signingOut: false,
    bootHidden: false,
    started: false
  };

  const BLOCKED_HOSTS = new Set([
    'localhost', 'metadata', 'metadata.google', 'metadata.google.internal',
    'instance-data', 'instance-data.ec2.internal', 'kubernetes.default',
    'kubernetes.default.svc', 'service.local'
  ]);
  const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.test', '.invalid', '.example', '.localdomain'];

  const VIEWS = {
    dashboard: ['Overview', 'Dashboard'],
    login: ['Account', 'Sign in'],
    scan: ['Testing', 'New scan'],
    results: ['Analysis', 'Scan results'],
    accessibility: ['Analysis', 'Accessibility'],
    seo: ['Analysis', 'SEO'],
    performance: ['Analysis', 'Performance'],
    mobile: ['Analysis', 'Mobile'],
    security: ['Analysis', 'Security configuration'],
    domain: ['Analysis', 'Domain configuration'],
    links: ['Analysis', 'Links'],
    monitors: ['Operations', 'Monitoring'],
    history: ['Records', 'Scan history'],
    compare: ['Analysis', 'Compare websites'],
    report: ['Export', 'Report viewer'],
    platform: ['System', 'Platform capability map'],
    ai: ['Configuration', 'AI provider connections'],
    domains: ['Configuration', 'Verified domains'],
    settings: ['Configuration', 'Settings']
  };
  const PUBLIC_VIEWS = new Set(['login']);
  const isProtected = name => Object.prototype.hasOwnProperty.call(VIEWS, name) && !PUBLIC_VIEWS.has(name);
  const signedIn = () => Boolean(state.firebaseUser || state.googleUser);

  function toast(message, kind = 'info') {
    const el = $('#toast');
    el.textContent = message;
    el.dataset.kind = kind;
    el.hidden = false;
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => { el.hidden = true; }, 4200);
  }

  function status(kind, text) {
    const pill = $('#status-pill');
    pill.dataset.state = kind;
    pill.querySelector('span').textContent = text;
  }

  function bootStatus(text) {
    const el = $('#boot-status');
    if (el && text) el.textContent = text;
  }

  function hideBoot() {
    if (state.bootHidden) return;
    state.bootHidden = true;
    const screen = $('#boot-screen');
    if (screen) screen.hidden = true;
    document.body.classList.remove('booting');
  }

  // The robot is a status surface, not a progress bar. It only shows states the
  // application has actually observed.
  function setRobotState(kind, title, detail) {
    const companion = $('#bot-companion');
    if (!companion) return;
    companion.dataset.state = kind || 'idle';
    const titleEl = $('#robot-status');
    const detailEl = $('#robot-detail');
    if (titleEl && title) titleEl.textContent = title;
    if (detailEl && detail !== undefined) detailEl.textContent = detail;
  }

  function setAuthRobot(kind, text) {
    const wrap = $('#auth-visual-status');
    const label = $('#auth-robot-status');
    if (wrap) wrap.dataset.state = kind || 'idle';
    if (label && text) label.textContent = text;
  }

  function showActivity(title, detail, kind = 'busy') {
    const dock = $('#activity-dock');
    if (!dock) return;
    const titleEl = $('#activity-title');
    const detailEl = $('#activity-detail');
    if (titleEl) titleEl.textContent = title || 'Working...';
    if (detailEl) detailEl.textContent = detail || '';
    dock.dataset.kind = kind;
    dock.hidden = false;
    clearTimeout(state.activityTimer);
    if (kind === 'error' || kind === 'ok') {
      state.activityTimer = setTimeout(() => { dock.hidden = true; }, 5200);
    }
  }

  function hideActivity() {
    const dock = $('#activity-dock');
    clearTimeout(state.activityTimer);
    state.activityTimer = null;
    if (dock) dock.hidden = true;
  }

  const AD_SEEN_KEY = 'webx.adSeen';

  function adAlreadySeen() {
    if (state.adGateBypass) return true;
    try { return sessionStorage.getItem(AD_SEEN_KEY) === '1'; }
    catch { state.adGateBypass = true; return true; }
  }

  function markAdSeen() {
    try { sessionStorage.setItem(AD_SEEN_KEY, '1'); }
    catch { state.adGateBypass = true; }
  }

  function runAdAction(action) {
    try { Promise.resolve(action()).catch(error => toast(error.message || 'The action could not be completed.', 'error')); }
    catch (error) { toast(error.message || 'The action could not be started.', 'error'); }
  }

  function showApiNotice(message) {
    const notice = $('#api-notice');
    const detail = $('#api-notice-text');
    if (notice) notice.hidden = false;
    if (detail && message) detail.textContent = message;
  }

  function readAuthNotice() {
    if (state.authNotice !== undefined) return state.authNotice;
    let notice = null;
    try {
      const params = new URLSearchParams(location.search);
      const auth = params.get('auth');
      if (auth === 'error') {
        const reason = params.get('reason') || '';
        notice = {
          kind: 'error',
          text: reason === 'access_denied'
            ? 'Google sign-in was cancelled, or this account is not allowed yet. Add it as a test user in the Google Cloud project, then try again.'
            : reason === 'email_not_verified'
              ? 'That Google account does not have a verified email address.'
              : reason === 'rate_limited'
                ? 'Too many sign-in attempts. Wait a few minutes and try again.'
                : 'Google sign-in could not be completed. Please try again.'
        };
      } else if (auth === 'signed_out') {
        notice = { kind: 'ok', text: 'You have been signed out.' };
      }
      if (auth) history.replaceState(null, '', location.pathname + location.hash);
    } catch { /* a malformed URL should not break the page */ }
    state.authNotice = notice;
    return notice;
  }

  function normalizeFirebaseUser(user) {
    if (!user) return null;
    const metadata = user.metadata || {};
    const created = Date.parse(metadata.creationTime || '');
    const lastSeen = Date.parse(metadata.lastSignInTime || '');
    const providerData = Array.isArray(user.providerData) ? user.providerData : [];
    return {
      uid: user.uid,
      name: user.displayName || user.email || 'Account',
      email: user.email || '',
      picture: user.photoURL || '',
      emailVerified: Boolean(user.emailVerified),
      provider: providerData[0] && providerData[0].providerId ? providerData[0].providerId : '',
      createdAt: Number.isFinite(created) ? created : 0,
      lastSignInAt: Number.isFinite(lastSeen) ? lastSeen : 0
    };
  }

  function waitForFirebase(timeoutMs = 3000) {
    if (window.WebxFirebase) return Promise.resolve(window.WebxFirebase);
    return new Promise(resolve => {
      let settled = false;
      const finish = value => {
        if (settled) return;
        settled = true;
        window.removeEventListener('webx:firebase-ready', onReady);
        resolve(value || null);
      };
      const onReady = () => finish(window.WebxFirebase);
      window.addEventListener('webx:firebase-ready', onReady, { once: true });
      window.setTimeout(() => finish(window.WebxFirebase), timeoutMs);
    });
  }

  function setAuthMode(mode) {
    state.authMode = mode === 'signup' || mode === 'reset' ? mode : 'signin';
    const nameField = $('#auth-name-field');
    const passwordField = $('#auth-password-field');
    const password = $('#auth-password');
    const email = $('#auth-email');
    const nameInput = $('#auth-name');
    const submitLabel = $('#auth-submit-label');
    const toggle = $('#auth-mode-toggle');
    const forgot = $('#auth-forgot');
    const heading = $('#login-heading');
    const subheading = $('#login-subheading');
    const passwordToggle = $('#auth-password-toggle');
    const passwordIcon = $('#auth-password-icon');
    const error = $('#auth-error');
    const status = $('#auth-status');
    if (password) password.type = 'password';
    if (passwordToggle) {
      passwordToggle.setAttribute('aria-pressed', 'false');
      passwordToggle.setAttribute('aria-label', 'Show password');
    }
    if (passwordIcon) passwordIcon.setAttribute('href', '#i-eye');
    if (email) { email.removeAttribute('aria-invalid'); email.autocomplete = state.authMode === 'signup' ? 'email' : 'username'; }
    if (nameInput) nameInput.removeAttribute('aria-invalid');
    if (password) {
      password.removeAttribute('aria-invalid');
      if (state.authMode === 'signup') {
        password.minLength = 8;
        password.placeholder = 'At least 8 characters';
      } else {
        password.removeAttribute('minlength');
        password.placeholder = 'Your password';
      }
    }
    if (error) { error.hidden = true; error.textContent = ''; }
    if (status) { status.hidden = true; status.textContent = ''; }
    if (state.authMode === 'signup') {
      if (nameField) nameField.hidden = false;
      if (passwordField) passwordField.hidden = false;
      if (password) password.autocomplete = 'new-password';
      if (submitLabel) submitLabel.textContent = 'Create secure account';
      if (toggle) toggle.textContent = 'Sign in instead';
      if (forgot) forgot.hidden = true;
      if (heading) heading.textContent = 'Create your account';
      if (subheading) subheading.textContent = 'One verified identity for scans, reports and provider keys.';
      setAuthRobot('idle', 'Create your secure WEBX identity.');
    } else if (state.authMode === 'reset') {
      if (nameField) nameField.hidden = true;
      if (passwordField) passwordField.hidden = true;
      if (password) password.value = '';
      if (submitLabel) submitLabel.textContent = 'Send reset link';
      if (toggle) toggle.textContent = 'Back to sign in';
      if (forgot) forgot.hidden = true;
      if (heading) heading.textContent = 'Reset your password';
      if (subheading) subheading.textContent = 'If the account exists, Firebase will email a secure reset link.';
      setAuthRobot('idle', 'Password recovery is handled by Firebase.');
    } else {
      if (nameField) nameField.hidden = true;
      if (passwordField) passwordField.hidden = false;
      if (password) password.autocomplete = 'current-password';
      if (submitLabel) submitLabel.textContent = 'Sign in';
      if (toggle) toggle.textContent = 'Create account';
      if (forgot) forgot.hidden = false;
      if (heading) heading.textContent = 'Welcome back';
      if (subheading) subheading.textContent = 'Sign in to open your private testing workspace.';
      setAuthRobot('idle', 'WEBX AI is ready to verify you.');
    }
  }

  function authFormError(message, field) {
    const error = $('#auth-error');
    if (field && typeof field.focus === 'function') {
      field.setAttribute('aria-invalid', 'true');
      field.focus();
    }
    if (!error) return;
    error.textContent = message;
    error.hidden = false;
  }

  function authFormStatus(message) {
    const status = $('#auth-status');
    if (!status) return;
    status.textContent = message;
    status.hidden = false;
  }

  function showAuthLoading() {
    const status = $('#login-status');
    if (!status) return;
    status.hidden = false;
    status.dataset.kind = 'ok';
    status.textContent = 'Checking your session…';
  }

  function renderAccount() {
    const button = $('#account-button');
    const label = $('#account-label');
    const avatar = $('#account-avatar');
    const icon = $('#account-icon');
    if (!button || !label) return;
    const user = state.googleUser;
    if (user) {
      const name = String(user.name || user.email || 'Account').trim();
      label.textContent = name.split(/\s+/)[0].slice(0, 24);
      button.classList.add('signed-in');
      button.setAttribute('aria-label', 'Signed in as ' + (user.email || name) + '. Open account.');
      if (avatar) {
        if (user.picture) { avatar.src = user.picture; avatar.hidden = false; }
        else { avatar.hidden = true; avatar.removeAttribute('src'); }
      }
      if (icon) icon.hidden = Boolean(user.picture);
    } else {
      label.textContent = 'Sign in';
      button.classList.remove('signed-in');
      button.setAttribute('aria-label', 'Sign in');
      if (avatar) { avatar.hidden = true; avatar.removeAttribute('src'); }
      if (icon) icon.hidden = false;
    }
  }

  function renderLogin() {
    const signedOut = $('#login-signed-out');
    const signedIn = $('#login-signed-in');
    if (!signedOut || !signedIn) return;
    const user = state.googleUser;
    const heading = $('#login-heading');
    const subheading = $('#login-subheading');
    signedOut.hidden = Boolean(user);
    signedIn.hidden = !user;
    if (user) {
      const name = $('#login-name');
      const email = $('#login-email');
      const avatar = $('#login-avatar');
      const role = $('#login-role');
      const verified = $('#login-verified');
      const accountStatus = $('#login-account-status');
      const memberSince = $('#login-created');
      const lastSignIn = $('#login-last-signin');
      const session = $('#login-session');
      if (name) name.textContent = user.name || 'Signed in';
      if (email) email.textContent = user.email || '';
      if (avatar) {
        if (user.picture) {
          avatar.src = user.picture;
          avatar.alt = (user.name || 'Account') + ' profile photo';
          avatar.hidden = false;
        } else {
          avatar.hidden = true;
          avatar.removeAttribute('src');
          avatar.alt = '';
        }
      }
      if (role) role.textContent = state.account && state.account.role ? state.account.role : 'Member';
      if (verified) {
        verified.textContent = user.emailVerified ? 'Verified' : 'Verification pending';
        verified.dataset.state = user.emailVerified ? 'ok' : 'warn';
      }
      if (accountStatus) {
        const status = String((state.account && state.account.status) || 'active');
        accountStatus.textContent = status.charAt(0).toUpperCase() + status.slice(1);
      }
      if (memberSince) {
        memberSince.textContent = user.createdAt ? timestamp(user.createdAt) : '—';
      }
      if (lastSignIn) {
        lastSignIn.textContent = user.lastSignInAt ? timestamp(user.lastSignInAt) : 'This session';
      }
      if (session) {
        const expiry = state.sessionInfo && state.sessionInfo.expirationTime
          ? Date.parse(state.sessionInfo.expirationTime)
          : state.account && state.account.session && state.account.session.expiresAt
            ? Number(state.account.session.expiresAt)
            : 0;
        session.textContent = expiry ? 'Active until ' + timestamp(expiry) : 'Active now';
      }
      if (heading) heading.textContent = 'Identity verified';
      if (subheading) subheading.textContent = 'Your private testing workspace is unlocked.';
      setAuthRobot('ok', 'Identity verified. Workspace unlocked.');
      const continueButton = $('#login-signed-in [data-nav]');
      if (continueButton) {
        const target = state.pendingView && VIEWS[state.pendingView] ? state.pendingView : 'dashboard';
        continueButton.dataset.nav = target;
        continueButton.textContent = 'Continue to ' + VIEWS[target][1].toLowerCase();
      }
    } else {
      if (heading) heading.textContent = state.authMode === 'signup' ? 'Create your account' : state.authMode === 'reset' ? 'Reset your password' : 'Welcome back';
      if (subheading) subheading.textContent = state.authMode === 'signup'
        ? 'One verified identity for scans, reports and provider keys.'
        : state.authMode === 'reset'
          ? 'If the account exists, Firebase will email a secure reset link.'
          : 'Sign in to open your private testing workspace.';
      if (!state.authBusy) {
        const notice = state.authNotice;
        if (notice && notice.kind === 'error') setAuthRobot('error', 'Sign-in needs attention. Check the message above.');
        else setAuthRobot('idle', state.authMode === 'signup' ? 'Create your secure WEBX identity.' : 'WEBX AI is ready to verify you.');
      }
    }
    const status = $('#login-status');
    if (!status) return;
    let notice = readAuthNotice();
    const needsVerification = Boolean(user && state.firebaseUser && !state.firebaseUser.emailVerified);
    if (!notice && needsVerification) {
      notice = { kind: 'ok', text: 'Your email is not verified yet. Check your inbox, or resend the verification email.' };
    }
    const resend = $('#verify-resend');
    if (resend) resend.hidden = !needsVerification;
    if (notice) {
      status.hidden = false;
      status.dataset.kind = notice.kind;
      status.textContent = notice.text;
    } else {
      status.hidden = true;
      status.textContent = '';
      delete status.dataset.kind;
    }
  }

  async function loadAuthSession() {
    showAuthLoading();
    bootStatus('Checking your secure session...');
    const fb = await waitForFirebase();
    if (fb) {
      state.firebaseAvailable = true;
      try {
        await fb.ready;
        if (fb.redirectSettled) {
          try { await fb.redirectSettled; } catch { /* error is consumed below */ }
        }
        const user = await Promise.race([
          fb.waitForUser(),
          new Promise(resolve => window.setTimeout(() => resolve(fb.currentUser ? fb.currentUser() : null), 5000))
        ]);
        state.firebaseUser = user || null;
        state.googleUser = normalizeFirebaseUser(user);
        if (user && typeof fb.getSessionInfo === 'function') {
          try { state.sessionInfo = await fb.getSessionInfo(); } catch { state.sessionInfo = null; }
        }
        const redirectError = typeof fb.consumeRedirectError === 'function' ? fb.consumeRedirectError() : null;
        if (redirectError) {
          state.authNotice = { kind: 'error', text: fb.friendlyError(redirectError) };
        }
        fb.onAuthStateChanged(next => {
          state.firebaseUser = next || null;
          state.googleUser = normalizeFirebaseUser(next);
          if (next && typeof fb.getSessionInfo === 'function') {
            fb.getSessionInfo().then(info => { state.sessionInfo = info; renderLogin(); }).catch(() => {});
          }
          if (!next) {
            state.sessionInfo = null;
            state.account = null;
            state.aiConfigured = false;
            state.domains = [];
            state.domainPolicy = null;
          }
          renderAccount();
          renderLogin();
          if (!next) {
            state.started = false;
            if (state.currentView && isProtected(state.currentView)) {
              const explicitExit = state.signingOut || state.sessionExpiring
                || (state.authNotice && /signed out|expired/i.test(state.authNotice.text || ''));
              if (!explicitExit) {
                state.authNotice = { kind: 'ok', text: 'Sign in to continue.' };
              }
              navigate('login');
            }
          } else {
            afterSignIn();
            startApp();
          }
        });
        renderAccount();
        renderLogin();
        return;
      } catch {
        // Only fall back to the legacy PHP session when Firebase itself failed
        // to initialise. A signed-out Firebase user must never be replaced by a
        // different legacy account.
        state.firebaseAvailable = false;
      }
    }
    bootStatus('Checking the existing session...');
    try {
      const response = await fetch('/auth/me.php', {
        credentials: 'same-origin',
        headers: { Accept: 'application/json' },
        cache: 'no-store'
      });
      if (!response.ok) throw new Error('HTTP ' + response.status);
      const data = await response.json();
      state.googleUser = data && data.authenticated && data.user ? data.user : null;
    } catch {
      state.googleUser = null;
    }
    renderAccount();
    renderLogin();
  }

  async function handleGoogleSignIn(event) {
    const fb = window.WebxFirebase;
    if (!fb) return; // Keep the existing PHP Google flow as a fallback.
    event.preventDefault();
    if (state.authBusy) return;
    state.authBusy = true;
    const button = $('#google-signin');
    if (button) button.setAttribute('aria-busy', 'true');
    state.authNotice = { kind: 'ok', text: 'Opening Google sign-in...' };
    setAuthRobot('busy', 'Opening Google sign-in...');
    renderLogin();
    try {
      if (typeof fb.setRemember === 'function') {
        await fb.setRemember($('#auth-remember') ? $('#auth-remember').checked : true);
      }
      setAuthRobot('busy', 'Verifying your identity with Google...');
      const result = await fb.signInWithGoogle();
      if (result && result.user) {
        state.authNotice = { kind: 'ok', text: 'Signed in with Google.' };
        setAuthRobot('ok', 'Identity verified. Opening your workspace.');
        afterSignIn();
      }
    } catch (error) {
      state.authNotice = { kind: 'error', text: fb.friendlyError(error) };
      setAuthRobot('error', 'Google sign-in needs attention.');
      renderLogin();
    } finally {
      state.authBusy = false;
      if (button) button.removeAttribute('aria-busy');
    }
  }

  async function handleEmailAuth(event) {
    event.preventDefault();
    if (state.authBusy) return;
    const fb = window.WebxFirebase;
    if (!fb) {
      authFormError('Email sign-in is unavailable right now. Use Google sign-in or reload the page.');
      setAuthRobot('error', 'Email sign-in is unavailable in this browser.');
      return;
    }
    const email = ($('#auth-email').value || '').trim();
    const password = $('#auth-password').value || '';
    const name = ($('#auth-name').value || '').trim();
    const mode = state.authMode;
    if (!email || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      authFormError('Enter a valid email address.', $('#auth-email'));
      setAuthRobot('error', 'The email address needs attention.');
      return;
    }
    if (mode === 'signup' && password.length < 8) {
      authFormError('Use a password with at least 8 characters.', $('#auth-password'));
      setAuthRobot('error', 'Choose a stronger password for the new account.');
      return;
    }
    if (mode === 'signin' && !password) {
      authFormError('Enter your password.', $('#auth-password'));
      setAuthRobot('error', 'A password is required to sign in.');
      return;
    }
    if (mode === 'signup' && !name) {
      authFormError('Enter a display name.', $('#auth-name'));
      setAuthRobot('error', 'Add a display name for your account.');
      return;
    }
    if (mode === 'signup' && name.length > 80) {
      authFormError('Keep the display name under 80 characters.', $('#auth-name'));
      return;
    }
    state.authBusy = true;
    const submit = $('#auth-submit');
    const error = $('#auth-error');
    const status = $('#auth-status');
    if (submit) { submit.disabled = true; submit.setAttribute('aria-busy', 'true'); }
    if (error) { error.hidden = true; error.textContent = ''; }
    if (status) { status.hidden = true; status.textContent = ''; }
    if (mode === 'signup') setAuthRobot('busy', 'Creating your secure WEBX account...');
    else if (mode === 'reset') setAuthRobot('busy', 'Requesting a secure reset link...');
    else setAuthRobot('busy', 'Verifying your identity...');
    try {
      if (mode !== 'reset' && typeof fb.setRemember === 'function') {
        try {
          await fb.setRemember($('#auth-remember') ? $('#auth-remember').checked : true);
        } catch {
          // A blocked storage policy can still allow the current session.
        }
      }
      if (mode === 'signup') {
        await fb.signUpWithEmail(email, password, name);
        state.authNotice = { kind: 'ok', text: 'Account created. Check your email to verify your address.' };
        authFormStatus(state.authNotice.text);
        setAuthRobot('ok', 'Account created. Verify your email to finish.');
      } else if (mode === 'reset') {
        await fb.sendPasswordReset(email);
        authFormStatus('If an account exists for that email, a password reset link has been sent.');
        setAuthRobot('ok', 'Reset email requested through Firebase.');
      } else {
        await fb.signInWithEmail(email, password);
        state.authNotice = { kind: 'ok', text: 'Signed in.' };
        setAuthRobot('ok', 'Identity verified. Opening your workspace.');
        afterSignIn();
      }
    } catch (err) {
      authFormError(fb.friendlyError(err));
      setAuthRobot('error', 'The authentication request needs attention.');
    } finally {
      state.authBusy = false;
      if (submit) { submit.disabled = false; submit.removeAttribute('aria-busy'); }
    }
  }

  async function handleSignOut(event) {
    const fb = window.WebxFirebase;
    if (!fb || !state.firebaseUser) return; // Legacy PHP session: use the link.
    if (event && typeof event.preventDefault === 'function') event.preventDefault();
    state.signingOut = true;
    try { await fb.signOut(); } catch { /* the local state is cleared below */ }
    // Clear the old PHP session too, without leaving the SPA.
    fetch('/auth/logout.php', { credentials: 'same-origin', cache: 'no-store' }).catch(() => {});
    state.firebaseUser = null;
    state.googleUser = null;
    state.account = null;
    state.sessionInfo = null;
    state.aiConfigured = false;
    state.pendingView = null;
    state.providers = null;
    state.domains = [];
    state.domainPolicy = null;
    state.history = [];
    state.current = null;
    state.started = false;
    state.authNotice = { kind: 'ok', text: 'You have been signed out.' };
    status('idle', 'Scanner idle');
    setRobotState('idle', 'WEBX AI is signed out', 'Sign in to run a scan or open stored reports.');
    setAuthRobot('ok', 'Signed out securely. Session cleared.');
    hideActivity();
    const password = $('#auth-password');
    if (password) password.value = '';
    setAuthMode('signin');
    renderAccount();
    navigate('login');
    renderLogin();
    state.signingOut = false;
  }

  async function expireSession(message) {
    if (state.sessionExpiring) return;
    state.sessionExpiring = true;
    try { if (window.WebxFirebase) await window.WebxFirebase.signOut(); } catch { /* clear local state below */ }
    fetch('/auth/logout.php', { credentials: 'same-origin', cache: 'no-store' }).catch(() => {});
    state.firebaseUser = null;
    state.googleUser = null;
    state.account = null;
    state.sessionInfo = null;
    state.aiConfigured = false;
    state.providers = null;
    state.domains = [];
    state.domainPolicy = null;
    state.started = false;
    state.pendingView = null;
    status('idle', 'Session ended');
    setRobotState('error', 'Session ended', 'Sign in again to reach private scans and reports.');
    setAuthRobot('error', message || 'Your session expired. Sign in again.');
    hideActivity();
    state.authNotice = { kind: 'error', text: message || 'Your session expired. Sign in again.' };
    setAuthMode('signin');
    renderAccount();
    navigate('login');
    renderLogin();
    state.sessionExpiring = false;
  }

  async function handleResendVerification() {
    const fb = window.WebxFirebase;
    if (!fb || !state.firebaseUser) return;
    const button = $('#verify-resend');
    if (button) { button.disabled = true; button.setAttribute('aria-busy', 'true'); }
    try {
      await fb.sendVerification();
      state.authNotice = { kind: 'ok', text: 'Verification email sent. Check your inbox.' };
      setAuthRobot('ok', 'Verification email sent through Firebase.');
    } catch (error) {
      state.authNotice = { kind: 'error', text: fb.friendlyError(error) };
      setAuthRobot('error', 'The verification email could not be sent.');
    } finally {
      if (button) { button.disabled = false; button.removeAttribute('aria-busy'); }
      renderLogin();
    }
  }

  function closeAdGate(runPending) {
    const gate = $('#ad-gate');
    if (!gate || gate.hidden) return;
    const pending = state.adGatePending;
    const focusTarget = state.adGateReturnFocus;
    state.adGatePending = null;
    state.adGateReturnFocus = null;
    gate.hidden = true;
    if (focusTarget && typeof focusTarget.focus === 'function') focusTarget.focus();
    if (runPending && typeof pending === 'function') runAdAction(pending);
  }

  function withAd(label, action) {
    if (typeof action !== 'function') return;
    if (adAlreadySeen()) { runAdAction(action); return; }
    const gate = $('#ad-gate');
    if (!gate) { markAdSeen(); runAdAction(action); return; }
    state.adGatePending = action;
    state.adGateReturnFocus = document.activeElement;
    const actionLabel = $('#ad-gate-action');
    if (actionLabel) actionLabel.textContent = label || 'your action';
    gate.hidden = false;
    const continueButton = $('#ad-gate-continue');
    if (continueButton) continueButton.focus();
  }

  function wireAdGate() {
    $('#ad-gate-continue').addEventListener('click', () => {
      markAdSeen();
      closeAdGate(true);
    });
    $('#ad-gate-cancel').addEventListener('click', () => {
      closeAdGate(false);
      toast('Action cancelled. Nothing was changed.');
    });
    document.addEventListener('keydown', event => {
      const gate = $('#ad-gate');
      if (event.key === 'Escape' && gate && !gate.hidden) closeAdGate(false);
    });
  }

  async function authHeaders(extra = {}) {
    const headers = { ...extra };
    if (state.token) headers.Authorization = 'Bearer ' + state.token;
    if (state.firebaseUser && window.WebxFirebase) {
      try {
        const idToken = await window.WebxFirebase.getIdToken();
        if (idToken) headers['X-Firebase-Token'] = idToken;
      } catch {
        // The optional operator token remains the fallback.
      }
    }
    return headers;
  }

  async function api(path, options = {}) {
    const headers = await authHeaders(options.headers || {});
    if (options.body) headers['Content-Type'] = 'application/json';
    let response;
    try {
      response = await fetch(apiUrl(path), { ...options, headers });
    } catch {
      throw new Error('The scanner API is unavailable. Check the server connection and try again.');
    }
    const type = response.headers.get('content-type') || '';
    const payload = type.includes('json') ? await response.json() : await response.text();
    if (!response.ok) {
      if (response.status === 403 && payload && payload.code === 'ACCOUNT_SUSPENDED' && signedIn()) {
        const suspended = new Error(payload.error || 'This account is suspended.');
        suspended.status = 403;
        await expireSession(suspended.message);
        throw suspended;
      }
      if (response.status === 401 && signedIn() && !options.allowUnauthorized) {
        const expired = new Error('Your session expired. Sign in again to continue.');
        expired.status = 401;
        await expireSession(expired.message);
        throw expired;
      }
      const message = payload && payload.error ? payload.error
        : response.status === 404
          ? 'The scanner API is not available on this hosting. Static hosting can serve the interface only; connect the Node.js backend (set WEBX_CONFIG.apiBase in config.js) to enable scanning, monitoring and PDF reports.'
          : 'Request failed (HTTP ' + response.status + ').';
      const error = new Error(message);
      error.status = response.status;
      if (payload && payload.code) error.code = payload.code;
      if (payload && payload.domain) error.domain = payload.domain;
      throw error;
    }
    return payload;
  }

  async function loadAccount() {
    if (!state.firebaseUser) return;
    try {
      const data = await api('/account/me');
      if (data && data.user) {
        state.account = {
          ...data.user,
          role: data.role || (data.operator ? 'Operator' : 'Member'),
          operator: Boolean(data.operator),
          status: data.status || 'active',
          session: data.session || null
        };
        renderLogin();
      }
    } catch {
      // Account metadata is supplementary. An expired token is handled by api().
    }
  }

  async function loadAiAvailability() {
    try {
      const data = await api('/providers');
      state.providers = data;
      const list = Array.isArray(data && data.providers) ? data.providers : [];
      state.aiConfigured = list.some(item => Boolean(item && item.connection));
    } catch {
      state.aiConfigured = false;
    }
  }

  function afterSignIn() {
    const target = state.pendingView;
    state.pendingView = null;
    if (state.currentView === 'login' || !state.currentView) {
      navigate(target && VIEWS[target] ? target : 'dashboard');
    }
    startApp();
  }

  function navigate(name, options = {}) {
    if (!VIEWS[name]) name = 'dashboard';
    if (isProtected(name) && !signedIn()) {
      state.pendingView = name;
      if (name !== 'login') {
        state.authNotice = {
          kind: 'ok',
          text: 'Sign in to open ' + VIEWS[name][1].toLowerCase() + '. Your scans and settings stay tied to your account.'
        };
      }
      name = 'login';
    }
    if (isProtected(name) && signedIn() && state.firebaseUser && !state.firebaseUser.emailVerified) {
      state.pendingView = name;
      state.authNotice = { kind: 'ok', text: 'Verify your email address before opening the workspace.' };
      name = 'login';
    }
    state.currentView = name;
    document.body.dataset.view = name;
    $$('[data-view]').forEach(section => { section.hidden = section.dataset.view !== name; });
    $$('#nav button[data-nav], .nav-secondary button[data-nav]').forEach(button => {
      if (button.dataset.nav === name) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    });
    $('#view-kicker').textContent = VIEWS[name][0];
    $('#view-title').textContent = VIEWS[name][1];
    // The hash mirrors the visible view; hashchange ignores the echo to avoid a loop.
    if (options.syncHash !== false && location.hash.slice(1) !== name) location.hash = name;
    if (reducedMotion()) window.scrollTo(0, 0);
    else window.scrollTo({ top: 0, behavior: 'smooth' });
    if (name === 'dashboard') renderDashboard();
    if (name === 'login') renderLogin();
    if (name === 'history') renderHistory();
    if (name === 'settings') loadSettings();
    if (name === 'domains') loadDomains();
    if (name === 'ai') loadProviders();
    if (name === 'report') renderReport();
    if (name === 'monitors') renderMonitors();
    if (name === 'compare') renderCompare();
    if (name === 'platform') renderPlatform();
    if (name === 'seo') renderSeo();
    if (name === 'mobile') renderMobile();
    if (name === 'domain') renderDomain();
  }

  function colorFor(score) {
    if (typeof score !== 'number') return 'var(--faint)';
    if (score >= 85) return 'var(--good)';
    if (score >= 65) return 'var(--accent)';
    if (score >= 45) return 'var(--warn)';
    return 'var(--bad)';
  }

  function applyBars(root) {
    $$('[data-w]', root).forEach(element => {
      element.style.setProperty('--w', Math.max(0, Math.min(100, Number(element.dataset.w) || 0)) + '%');
      if (element.dataset.c) element.style.setProperty('--c', element.dataset.c);
    });
  }

  function bar(percent, color) {
    return `<div class="bar"><i data-w="${Number(percent) || 0}" data-c="${esc(color || 'var(--accent)')}"></i></div>`;
  }

  function empty(title, message, action, label = 'Open scan page') {
    return `<div class="empty"><strong>${esc(title)}</strong><span>${esc(message)}</span>${action ? `<div><button type="button" class="ghost" data-nav="${esc(action)}">${esc(label)}</button></div>` : ''}</div>`;
  }

  function tableWrap(content, wide = false) {
    return `<div class="table-scroll${wide ? ' wide' : ''}">${content}</div>`;
  }

  function timestamp(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? 'unknown time' : date.toLocaleString();
  }

  function countOf(value) {
    if (Array.isArray(value)) return value.length;
    if (typeof value === 'number') return value;
    if (value === undefined || value === null || value === '') return '—';
    return String(value);
  }

  function signed(value) {
    const number = Number(value) || 0;
    return number > 0 ? '+' + number : String(number);
  }

  function deltaClass(value) {
    const number = Number(value) || 0;
    return number > 0 ? 'up' : number < 0 ? 'down' : 'flat';
  }

  function showInputError(message, inputSelector, errorSelector) {
    const error = $(errorSelector);
    error.hidden = false;
    error.textContent = message;
    $(inputSelector).focus();
    return null;
  }

  // Immediate feedback only. The server remains authoritative for DNS and SSRF
  // checks, so this deliberately does not duplicate its address-range logic.
  function validateTargetInput(raw, inputSelector = '#scan-url', errorSelector = '#scan-error') {
    const fail = message => showInputError(message, inputSelector, errorSelector);
    const value = String(raw || '').trim();
    if (!value) return fail('Enter a website address to test.');
    if (value.length > 2048) return fail('That address is too long (maximum 2048 characters).');
    if (/[\u0000-\u001f\u007f]/.test(value)) return fail('That address contains invalid characters.');
    let candidate = value;
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)) candidate = 'https://' + candidate;
    let url;
    try { url = new URL(candidate); } catch { return fail('That does not look like a valid URL.'); }
    if (!/^https?:$/.test(url.protocol)) return fail('Only http and https addresses can be tested.');
    if (url.username || url.password) return fail('Addresses with embedded credentials are not allowed.');
    const host = url.hostname.toLowerCase().replace(/^\[|\]$/, '');
    if (!host) return fail('Enter a website address with a domain name.');
    if (host.endsWith('.')) return fail('Remove the trailing dot from the domain name.');
    if (BLOCKED_HOSTS.has(host) || BLOCKED_SUFFIXES.some(suffix => host.endsWith(suffix)) || !host.includes('.')) {
      return fail('Scanning internal, local or reserved hostnames is blocked.');
    }
    url.hash = '';
    return url.href;
  }

  function instrument(score) {
    const circumference = 2 * Math.PI * 88;
    const value = typeof score === 'number' ? score : 0;
    const offset = typeof score === 'number' ? circumference * (1 - value / 100) : circumference;
    const ticks = Array.from({ length: 24 }, (_, index) => {
      const angle = index * 15 * Math.PI / 180;
      const x1 = 100 + 106 * Math.cos(angle), y1 = 100 + 106 * Math.sin(angle);
      const x2 = 100 + (index % 2 ? 112 : 115) * Math.cos(angle), y2 = 100 + (index % 2 ? 112 : 115) * Math.sin(angle);
      return `<line class="tick" x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}"></line>`;
    }).join('');
    return `<div class="instrument">
      <div class="dial">
        <svg viewBox="0 0 200 200" aria-label="${typeof score === 'number' ? 'Score ' + score + ' out of 100' : 'Score withheld due to incomplete coverage'}" role="img">
          ${ticks}
          <circle class="track" cx="100" cy="100" r="88" fill="none"></circle>
          <circle class="value" cx="100" cy="100" r="88" fill="none" stroke-dasharray="${circumference.toFixed(2)}" stroke-dashoffset="${offset.toFixed(2)}"></circle>
        </svg>
        <div class="readout"><b class="num">${typeof score === 'number' ? score : '—'}</b><small>out of 100</small></div>
      </div>
      <span class="grade-badge">Grade ${esc(state.current.grade)}</span>
      <p class="coverage-note">${state.current.coverage}% coverage, ${esc(hostOf(state.current.url))}</p>
    </div>`;
  }

  function categoryRows(report) {
    return Object.entries(report.categories || {}).map(([name, category]) => {
      const label = name === 'Security' ? 'Security configuration' : name === 'Mobile' ? 'Mobile responsiveness' : name;
      return `<div class="cat-row"><div>${esc(label)}<em>${category.passed} passed, ${category.failed} failed, ${category.unavailable} unavailable</em></div>
        ${bar(category.score === null ? 0 : category.score, colorFor(category.score))}<b>${category.score === null ? '—' : category.score}</b></div>`;
    }).join('');
  }

  function issueList(items) {
    if (!items.length) return `<div class="empty"><strong>Nothing failed here</strong><span>Automated checks did not find a problem in this category.</span></div>`;
    return items.map(issue => `<details class="issue" data-sev="${esc(issue.sev)}">
      <summary><span class="severity">${esc(cap(issue.sev))}</span><strong>${esc(issue.name)}</strong><span class="category">${esc(issue.cat)}</span></summary>
      <div class="body">
        ${issue.detail ? `<code>${esc(issue.detail)}</code>` : ''}
        <div><h4>Why it matters</h4><p>${esc(issue.why)}</p></div>
        ${issue.ai ? `<div><h4>Explanation</h4><p>${esc(issue.ai)}</p></div>` : ''}
        <div><h4>How to fix it</h4><p>${esc(issue.fix)}</p></div>
        ${issue.snippet || issue.fixSnippet ? `<code>${esc(issue.snippet || issue.fixSnippet)}</code>` : ''}
      </div></details>`).join('');
  }

  function warningList(warnings) {
    if (!warnings || !warnings.length) return '';
    return `<div class="notice"><strong>${warnings.length} check${warnings.length === 1 ? '' : 's'} not evaluated</strong><p>${esc(warnings.map(w => w.name + ' (' + w.status + ')').join(', '))}</p></div>`;
  }

  function metricFacts(metrics, labels = {}) {
    const entries = metrics && typeof metrics === 'object'
      ? Object.entries(metrics).filter(([, value]) => value !== undefined && value !== null)
      : [];
    if (!entries.length) return `<p class="muted">No metrics were captured for this category in the selected scan.</p>`;
    return `<dl class="facts">${entries.map(([key, value]) => {
      let display;
      if (Array.isArray(value)) display = value.length ? value.slice(0, 6).join(', ') : 'none';
      else if (value && typeof value === 'object') display = JSON.stringify(value);
      else display = String(value);
      return `<dt>${esc(labels[key] || cap(key.replace(/[_-]/g, ' ')))}</dt><dd>${esc(display.slice(0, 280))}</dd>`;
    }).join('')}</dl>`;
  }

  function renderResults() {
    const report = state.current;
    const target = $('#result-content');
    if (!report) { target.innerHTML = empty('No scan results yet', 'Run a scan to generate real, evidence-backed results.', 'scan'); return; }
    const perf = report.metrics && report.metrics.perf ? report.metrics.perf : {};
    const links = report.metrics && report.metrics.links ? report.metrics.links : {};
    const counts = { high: 0, medium: 0, low: 0 };
    report.issues.forEach(issue => { counts[issue.sev] = (counts[issue.sev] || 0) + 1; });
    const filtered = report.issues.filter(issue => state.filter === 'all' || issue.sev === state.filter);
    const summary = report.summary || {};
    target.innerHTML = `
      <div class="section-head"><div><h2>${esc(hostOf(report.url))}</h2><p>Scanned ${esc(timestamp(report.finishedAt))} in ${(report.durationMs / 1000).toFixed(1)}s, ${esc(report.engine || 'WEBX TEST AI')}</p></div>
      <button type="button" class="ghost" data-nav="report">View report</button></div>
      <div class="score-layout">
        <div class="panel instrument-panel">${instrument(report)}</div>
        <div class="panel"><h3>Score by category</h3><div class="categories">${categoryRows(report)}</div></div>
      </div>
      <div class="tiles spaced">
        <div class="tile"><span>Time to first byte</span><b>${perf.ttfb ?? '—'}<small> ms</small></b></div>
        <div class="tile"><span>Document load</span><b>${perf.total ?? '—'}<small> ms</small></b></div>
        <div class="tile"><span>JS / CSS</span><b>${perf.jsKB ?? '—'}<small> / ${perf.cssKB ?? '—'} KB</small></b></div>
        <div class="tile"><span>Pages crawled</span><b>${links.pagesCrawled ?? '—'}</b></div>
        <div class="tile"><span>Links checked</span><b>${links.checked ?? '—'}</b></div>
        <div class="tile"><span>High severity</span><b>${counts.high}</b></div>
      </div>
      <div class="panel spaced"><h3>Category detail</h3><div class="row-actions">
        <button type="button" class="ghost" data-nav="seo">SEO</button>
        <button type="button" class="ghost" data-nav="mobile">Mobile</button>
        <button type="button" class="ghost" data-nav="domain">Domain</button>
        <button type="button" class="ghost" data-nav="links">Links</button>
        <button type="button" class="ghost" data-nav="compare">Compare</button>
      </div></div>
      <div class="summary-box spaced"><h3>${esc(summary.headline || 'Scan summary')}</h3>
        <p class="muted">${esc(summary.coverageNote || '')} ${esc(summary.aiNote || '')}</p>
        ${(summary.prioritized || []).length ? `<ol>${summary.prioritized.map(i => `<li><strong>${esc(i.title)}</strong>: ${esc(i.fix)}</li>`).join('')}</ol>` : ''}
      </div>
      ${warningList(report.warnings)}
      <div class="tools"><div class="chips">${['all', 'high', 'medium', 'low'].map(value => `<button type="button" class="chip" data-filter="${value}" aria-pressed="${state.filter === value}">${value === 'all' ? 'All issues' : value[0].toUpperCase() + value.slice(1)}</button>`).join('')}</div>
      <button type="button" class="ghost" data-history-pdf="${esc(report.id)}">Download PDF</button></div>
      <div id="issue-list">${issueList(filtered)}</div>
      <details class="panel spaced"><summary>${report.passed.length} passed checks</summary>
        <div class="list-rows tight">${report.passed.map(item => `<div class="list-row"><span>${esc(item.cat)}</span><span>${esc(item.name)}</span></div>`).join('')}</div></details>`;
    applyBars(target);
  }

  function categoryView(containerId, categoryNames, title) {
    const target = $(containerId);
    const report = state.current;
    if (!report) { target.innerHTML = empty('No scan results yet', 'Run a scan first, then review this category.', 'scan'); return; }
    const issues = report.issues.filter(issue => categoryNames.includes(issue.cat));
    const passed = report.passed.filter(item => categoryNames.includes(item.cat));
    const warnings = (report.warnings || []).filter(item => categoryNames.includes(item.cat));
    target.innerHTML = `<div class="section-head"><div><h2>${esc(title)}</h2><p>${esc(report.url)}</p></div><button type="button" class="ghost" data-nav="results">All results</button></div>
      <div class="stats"><div class="stat"><span>Failed checks</span><b>${issues.length}</b></div><div class="stat"><span>Passed checks</span><b>${passed.length}</b></div><div class="stat"><span>Not evaluated</span><b>${warnings.length}</b></div><div class="stat"><span>Category score</span><b>${categoryNames.map(name => report.categories[name] ? report.categories[name].score : null).filter(v => typeof v === 'number')[0] ?? '—'}</b></div></div>
      ${warningList(warnings)}<h3 class="section-label">Findings</h3>${issueList(issues)}
      <details class="panel spaced"><summary>${passed.length} passed checks</summary><div class="list-rows tight">${passed.map(item => `<div class="list-row"><span>${esc(item.name)}</span><span class="sub">${esc(item.evidence || '')}</span></div>`).join('')}</div></details>`;
  }

  function renderPerformance() {
    const target = $('#perf-content');
    const report = state.current;
    if (!report) { target.innerHTML = empty('No scan results yet', 'Run a scan first, then review performance.', 'scan'); return; }
    const perf = report.metrics && report.metrics.perf ? report.metrics.perf : {};
    const connection = report.metrics && report.metrics.connection ? report.metrics.connection : {};
    categoryView('#perf-content', ['Performance'], 'Performance');
    const tiles = `<div class="tiles spaced">
      <div class="tile"><span>TTFB</span><b>${perf.ttfb ?? '—'}<small> ms</small></b></div>
      <div class="tile"><span>Document</span><b>${perf.total ?? '—'}<small> ms</small></b></div>
      <div class="tile"><span>HTML</span><b>${perf.htmlKB ?? '—'}<small> KB</small></b></div>
      <div class="tile"><span>CSS</span><b>${perf.cssKB ?? '—'}<small> KB</small></b></div>
      <div class="tile"><span>JavaScript</span><b>${perf.jsKB ?? '—'}<small> KB</small></b></div>
      <div class="tile"><span>Largest resource</span><b>${perf.largestResourceKB ?? '—'}<small> KB</small></b></div>
      <div class="tile"><span>Requests</span><b>${perf.requests ?? '—'}</b></div>
      <div class="tile"><span>Redirects</span><b>${connection.redirects ?? '—'}</b></div>
      <div class="tile"><span>Resolved IP</span><b class="tile-compact">${esc(connection.resolvedAddress || '—')}</b></div>
    </div>`;
    target.insertAdjacentHTML('beforeend', tiles);
    if (perf.budgets) target.insertAdjacentHTML('beforeend', `<div class="panel spaced"><h3>Transfer budgets</h3>${metricFacts(perf.budgets)}</div>`);
    if (Array.isArray(perf.slow) && perf.slow.length) target.insertAdjacentHTML('beforeend', `<div class="notice spaced"><strong>Slow resources</strong><p>${esc(perf.slow.slice(0, 6).join(', '))}</p></div>`);
    const unavailable = (report.warnings || []).filter(w => w.cat === 'Performance');
    if (unavailable.length) target.insertAdjacentHTML('beforeend', warningList(unavailable));
  }

  function renderSeo() {
    const target = $('#seo-content');
    const report = state.current;
    if (!report) { target.innerHTML = empty('No scan results yet', 'Run a scan to see SEO metadata checks for a real page.', 'scan'); return; }
    const seo = report.metrics && report.metrics.seo ? report.metrics.seo : null;
    categoryView('#seo-content', ['SEO'], 'SEO metadata');
    target.insertAdjacentHTML('beforeend', `<div class="panel spaced"><h3>Observed SEO signals</h3>${metricFacts(seo, {
      title: 'Title', description: 'Meta description', canonical: 'Canonical URL', robots: 'Robots meta',
      indexable: 'Indexable signals', internalLinks: 'Internal links', imageAltCoverage: 'Image alt coverage',
      openGraph: 'Open Graph', twitterCard: 'Twitter card', sitemap: 'Sitemap', robotsTxt: 'robots.txt'
    })}<p class="muted spaced">These checks read markup and bounded HTTP probes. Search ranking is not measured or guaranteed.</p></div>`);
  }

  function renderMobile() {
    const target = $('#mobile-content');
    const report = state.current;
    if (!report) { target.innerHTML = empty('No scan results yet', 'Run a scan to see responsive markup checks for a real page.', 'scan'); return; }
    const mobile = report.metrics && report.metrics.mobile ? report.metrics.mobile : {};
    categoryView('#mobile-content', ['Mobile'], 'Mobile readiness');
    const viewport = mobile.viewport && typeof mobile.viewport === 'object'
      ? (mobile.viewport.raw || (mobile.viewport.deviceWidth ? 'width=device-width' : 'not declared'))
      : mobile.viewport;
    const overflow = mobile.overflowSignals && typeof mobile.overflowSignals === 'object'
      ? mobile.overflowSignals.total
      : mobile.overflowSignals;
    const tiles = `<div class="tiles spaced">
      <div class="tile"><span>Viewport</span><b class="tile-compact">${esc(viewport || 'not declared')}</b></div>
      <div class="tile"><span>Breakpoints</span><b>${countOf(mobile.breakpoints)}</b></div>
      <div class="tile"><span>Overflow signals</span><b>${countOf(overflow)}</b></div>
      <div class="tile"><span>Small fonts</span><b>${countOf(mobile.smallFontCount ?? mobile.smallFonts)}</b></div>
      <div class="tile"><span>Fixed widths</span><b>${countOf(mobile.fixedWidthCount ?? mobile.fixedWidths)}</b></div>
      <div class="tile"><span>Method</span><b class="tile-compact">${esc(mobile.method || 'static-analysis')}</b></div>
      <div class="tile"><span>Device rendering</span><b class="tile-compact">${esc(mobile.deviceRendering || 'not performed')}</b></div>
    </div>`;
    target.insertAdjacentHTML('beforeend', tiles);
    target.insertAdjacentHTML('beforeend', `<div class="notice spaced"><strong>How this is measured</strong><p>${esc(mobile.note || 'Static analysis of markup and stylesheets only. No real device rendering is claimed unless a browser check is configured and reported as available.')}</p></div>`);
  }

  function renderDomain() {
    const target = $('#domain-content');
    const report = state.current;
    if (!report) { target.innerHTML = empty('No scan results yet', 'Run a scan to see DNS and HTTP configuration evidence.', 'scan'); return; }
    const domain = report.metrics && report.metrics.domain ? report.metrics.domain : {};
    const connection = report.metrics && report.metrics.connection ? report.metrics.connection : {};
    categoryView('#domain-content', ['Domain'], 'Domain configuration');
    target.insertAdjacentHTML('beforeend', `<div class="panel spaced"><h3>Observed configuration</h3>${metricFacts({ ...connection, ...domain }, {
      status: 'HTTP status', statusText: 'Status text', ttfb: 'TTFB (ms)', total: 'Total (ms)', redirects: 'Redirects',
      resolvedAddress: 'Resolved address', truncated: 'Document truncated', tls: 'TLS certificate',
      https: 'HTTPS', robotsTxt: 'robots.txt', sitemap: 'Sitemap', dns: 'DNS'
    })}<p class="muted spaced">Certificate details appear only when the server exposes them during the scan. Unavailable values are never treated as passes.</p></div>`);
  }

  function renderSecurity() {
    const target = $('#sec-content');
    const report = state.current;
    if (!report) { target.innerHTML = empty('No scan results yet', 'Run a scan first, then review security configuration.', 'scan'); return; }
    categoryView('#sec-content', ['Security'], 'Security configuration');
    const facts = report.metrics && report.metrics.security ? report.metrics.security : {};
    const headerMap = report.metrics && report.metrics.security && report.metrics.security.headers;
    const gradeMap = report.metrics && report.metrics.security && report.metrics.security.grades;
    const headers = headerMap && typeof headerMap === 'object' ? headerMap : {};
    const grades = gradeMap && typeof gradeMap === 'object' ? gradeMap : {};
    const headerNames = Object.keys(headers);
    const rows = headerNames.length ? headerNames.map(name => {
      const raw = headers[name];
      const grade = grades[name] || 'missing';
      const icon = grade === 'present' ? 'i-check' : 'i-warning';
      return `<tr><td>${esc(name)}</td><td>${esc(raw === null || raw === undefined || raw === '' ? 'not returned' : String(raw).slice(0, 300))}</td><td><span class="grade" data-grade="${esc(grade)}"><svg aria-hidden="true"><use href="#${icon}"/></svg>${esc(grade)}</span></td></tr>`;
    }).join('') : '<tr><td colspan="3">No header map was captured for this scan. Run a new scan to collect response headers.</td></tr>';
    target.insertAdjacentHTML('beforeend', `<div class="panel spaced"><h3>Observed configuration</h3><dl class="facts">
      <dt>Cookies set</dt><dd>${facts.cookies ?? '—'}</dd><dt>CORS header</dt><dd>${esc(facts.cors || 'not set')}</dd>
      <dt>Mixed content</dt><dd>${facts.mixedContent ?? '—'}</dd><dt>Scanned address</dt><dd>${esc(report.url)}</dd></dl></div>`);
    target.insertAdjacentHTML('beforeend', `<div class="panel spaced"><h3>Security header inspector</h3>
      <p class="muted">Raw values are shown as returned. Grades are present, weak or missing.</p>
      ${tableWrap(`<table class="fact-table"><thead><tr><th>Header</th><th>Raw value</th><th>Grade</th></tr></thead><tbody>${rows}</tbody></table>`, true)}</div>`);
  }

  function linkTypeOf(item) {
    if (item.category) return String(item.category);
    return item.internal === false ? 'external' : 'internal';
  }

  function linkStatusOf(item) {
    if (item.error) return 'broken';
    const status = Number(item.status);
    if (!status) return 'unknown';
    return status >= 400 ? 'broken' : 'ok';
  }

  function renderLinkTable() {
    const body = $('#link-explorer-body');
    const counts = $('#link-explorer-counts');
    if (!body) return;
    const query = state.links.query.trim().toLowerCase();
    const filtered = state.links.all.filter(item => {
      if (query && !String(item.url || '').toLowerCase().includes(query) && !String(item.source || '').toLowerCase().includes(query)) return false;
      if (state.links.type !== 'all' && linkTypeOf(item) !== state.links.type) return false;
      if (state.links.status !== 'all' && linkStatusOf(item) !== state.links.status) return false;
      if (state.links.source !== 'all' && String(item.source || '') !== state.links.source) return false;
      return true;
    });
    if (counts) counts.textContent = `${filtered.length} shown of ${state.links.all.length} discovered links`;
    body.innerHTML = filtered.length ? filtered.slice(0, 200).map(item => {
      const status = linkStatusOf(item);
      return `<tr><td>${esc(item.url)}</td><td>${esc(linkTypeOf(item))}</td><td>${esc(item.source || '—')}</td>
        <td><span class="grade" data-grade="${status === 'broken' ? 'missing' : status === 'ok' ? 'present' : 'weak'}">${esc(item.status ? 'HTTP ' + item.status : status)}</span></td>
        <td>${esc(item.error || (item.checkedAt ? timestamp(item.checkedAt) : '—'))}</td></tr>`;
    }).join('') : '<tr><td colspan="5">No links match these filters. Clear the filters to see the full checked set.</td></tr>';
  }

  function renderLinks() {
    const target = $('#links-content');
    const report = state.current;
    if (!report) { target.innerHTML = empty('No scan results yet', 'Run a scan to explore the links discovered on a real page.', 'scan'); return; }
    const links = report.metrics && report.metrics.links ? report.metrics.links : {};
    const broken = links.broken || [], externalBroken = links.externalBroken || [];
    const fallback = [...broken, ...externalBroken].map(item => ({ ...item, category: item.category || 'internal', source: item.source || '' }));
    state.links.all = Array.isArray(links.all) ? links.all : fallback;
    state.links.type = 'all';
    state.links.status = 'all';
    state.links.source = 'all';
    state.links.query = '';
    const sources = [...new Set(state.links.all.map(item => item.source).filter(Boolean))];
    const brokenRows = broken.length ? broken.map(item => `<tr><td>${esc(item.url)}</td><td>${item.status ? 'HTTP ' + item.status : esc(item.error)}</td></tr>`).join('') : '<tr><td colspan="2">No broken internal links in the checked set.</td></tr>';
    target.innerHTML = `<div class="section-head"><div><h2>Link explorer</h2><p>${esc(report.url)}</p></div><button type="button" class="ghost" data-nav="results">All results</button></div>
      <div class="stats"><div class="stat"><span>Links found</span><b>${links.found ?? '—'}</b></div><div class="stat"><span>Internal checked</span><b>${links.checked ?? '—'}</b></div><div class="stat"><span>Pages crawled</span><b>${links.pagesCrawled ?? '—'}</b></div><div class="stat"><span>Broken</span><b>${broken.length + externalBroken.length}</b></div></div>
      <div class="panel"><h3>Discovered links</h3>
        <div class="explorer-tools">
          <div class="field"><label for="link-search">Search address or source</label><input id="link-search" type="search" placeholder="example.com" autocomplete="off"></div>
          <div class="field"><label for="link-type">Type</label><select id="link-type"><option value="all">All types</option><option value="internal">Internal</option><option value="external">External</option><option value="anchor">Anchor</option><option value="malformed">Malformed</option></select></div>
          <div class="field"><label for="link-status">Status</label><select id="link-status"><option value="all">All statuses</option><option value="ok">OK</option><option value="broken">Broken</option><option value="unknown">Unknown</option></select></div>
          <div class="field"><label for="link-source">Source page</label><select id="link-source"><option value="all">All sources</option>${sources.map(source => `<option value="${esc(source)}">${esc(hostOf(source))}</option>`).join('')}</select></div>
        </div>
        <p class="muted" id="link-explorer-counts"></p>
        ${tableWrap(`<table class="fact-table"><thead><tr><th>Address</th><th>Type</th><th>Source</th><th>Status</th><th>Result</th></tr></thead><tbody id="link-explorer-body"></tbody></table>`, true)}
      </div>
      <div class="panel spaced"><h3>Internal link failures</h3>${tableWrap(`<table class="fact-table"><thead><tr><th>Address</th><th>Result</th></tr></thead><tbody>${brokenRows}</tbody></table>`)}</div>
      <div class="panel spaced"><h3>Crawl details</h3><dl class="facts"><dt>External links sampled</dt><dd>${links.externalChecked ?? 0}</dd><dt>External failures</dt><dd>${externalBroken.length}</dd><dt>Malformed addresses</dt><dd>${(links.malformed || []).length}</dd><dt>robots.txt respected</dt><dd>${links.robotsRespected ? 'yes' : 'not found'}</dd><dt>Links beyond limit</dt><dd>${links.skipped ?? 0}</dd></dl></div>
      ${(links.pageFailures || []).length ? `<div class="notice"><strong>Page fetch failures</strong><p>${esc(links.pageFailures.map(p => p.url + ': ' + p.error).join('; '))}</p></div>` : ''}`;
    renderLinkTable();
  }

  function renderReport() {
    const target = $('#report-content');
    const report = state.current;
    const link = $('#report-download');
    if (!report) {
      target.innerHTML = empty('No report available', 'Complete a scan to generate a downloadable PDF.', 'scan');
      link.hidden = true;
      return;
    }
    link.hidden = false;
    const summary = report.summary || {};
    target.innerHTML = `<div class="panel"><h3>${esc(report.url)}</h3>
      <dl class="facts"><dt>Scan date</dt><dd>${esc(timestamp(report.finishedAt))}</dd><dt>Overall score</dt><dd>${typeof report.score === 'number' ? report.score + '/100' : 'withheld'}</dd>
      <dt>Grade</dt><dd>${esc(report.grade)}</dd><dt>Coverage</dt><dd>${report.coverage}%</dd><dt>Report version</dt><dd>${esc(report.reportVersion || report.engine || '1.1.0')}</dd>
      <dt>Explanation mode</dt><dd>${esc(report.aiMode || 'rule-based')}</dd><dt>Checks passed</dt><dd>${report.passed.length}</dd><dt>Issues found</dt><dd>${report.issues.length}</dd>
      <dt>Not evaluated</dt><dd>${(report.warnings || []).length}</dd></dl>
      <div class="summary-box tight"><h3>Summary</h3><p>${esc(summary.headline || '')}</p><p class="muted">${esc(summary.coverageNote || '')}</p></div>
      <p class="muted">The PDF includes category scores, coverage, passed/failed checks, broken links, accessibility, performance, security findings, recommended fixes, limitations and report version.</p></div>`;
  }

  async function downloadReport(id) {
    showActivity('Generating your security report...', 'The server is building a PDF from the stored scan.');
    setRobotState('busy', 'Generating your security report...', 'The server is assembling the PDF evidence and recommendations.');
    try {
      const headers = await authHeaders();
      const response = await fetch(apiUrl('/report/' + encodeURIComponent(id)), { headers });
      if (response.status === 401 && signedIn()) {
        await expireSession('Your session expired before the report could be generated. Sign in again.');
        throw new Error('Your session expired. Sign in again to generate the report.');
      }
      if (!response.ok) throw new Error('PDF could not be generated (HTTP ' + response.status + ').');
      const objectUrl = URL.createObjectURL(await response.blob());
      const anchor = document.createElement('a');
      anchor.href = objectUrl;
      anchor.download = 'webx-test-report.pdf';
      anchor.click();
      setTimeout(() => URL.revokeObjectURL(objectUrl), 5000);
      showActivity('Report ready', 'Your PDF download has started.', 'ok');
      setRobotState('ready', 'Report ready', 'The PDF was generated and the download started.');
    } catch (error) {
      showActivity('Report generation needs attention', error.message, 'error');
      setRobotState('error', 'Report generation needs attention', error.message);
      toast(error.message, 'error');
    }
  }

  function renderHistoryTable() {
    const target = $('#history-table');
    if (!target) return;
    const query = state.historyQuery.trim().toLowerCase();
    const items = state.history.filter(item => {
      if (!query) return true;
      return String(item.url || '').toLowerCase().includes(query) || String(item.id || '').toLowerCase().includes(query);
    });
    const sorted = [...items].sort((a, b) => {
      if (state.historySort === 'oldest') return (a.finishedAt || 0) - (b.finishedAt || 0);
      if (state.historySort === 'high') return (b.score ?? -1) - (a.score ?? -1);
      if (state.historySort === 'low') return (a.score ?? 101) - (b.score ?? 101);
      return (b.finishedAt || 0) - (a.finishedAt || 0);
    });
    if (!sorted.length) {
      target.innerHTML = state.history.length
        ? empty('No scans match the search', 'Clear the search field to see every stored scan.', 'scan', 'Run a new scan')
        : empty('No scans stored', 'Your completed scans will appear here.', 'scan');
      return;
    }
    target.innerHTML = tableWrap(`<table class="fact-table"><thead><tr><th>Compare</th><th>Website</th><th>Date</th><th>Score</th><th>Issues</th><th>Actions</th></tr></thead><tbody>
      ${sorted.map(item => `<tr><td><input type="checkbox" data-history-select="${esc(item.id)}" aria-label="Select ${esc(hostOf(item.url))} for comparison" ${state.historySelection.includes(item.id) ? 'checked' : ''}></td>
        <td>${esc(hostOf(item.url))}</td><td>${esc(timestamp(item.finishedAt))}</td><td>${typeof item.score === 'number' ? item.score : '—'}</td><td>${item.issueCount ?? '—'}</td>
        <td><button type="button" class="table-button" data-open="${esc(item.id)}">Open</button> <button type="button" class="table-button" data-history-pdf="${esc(item.id)}">PDF</button> <button type="button" class="table-button" data-delete="${esc(item.id)}">Delete</button></td></tr>`).join('')}
      </tbody></table>`, true);
  }

  function updateHistorySelectionUI() {
    const button = $('#history-compare');
    if (!button) return;
    button.disabled = state.historySelection.length !== 2;
    button.textContent = 'Compare selected (' + state.historySelection.length + '/2)';
  }

  async function renderHistory() {
    const target = $('#history-content');
    try {
      const data = await api('/history?limit=50');
      state.history = data.scans || [];
    } catch (error) { target.innerHTML = `<p class="error">${esc(error.message)}</p>`; return; }
    const available = new Set(state.history.map(item => item.id));
    state.historySelection = state.historySelection.filter(id => available.has(id));
    target.innerHTML = `<div id="history-table"></div>`;
    renderHistoryTable();
    updateHistorySelectionUI();
  }

  function renderCompare() {
    const target = $('#compare-content');
    target.innerHTML = empty('No comparison yet', 'Enter two public URLs above, or select two scans in History, then compare them.', 'history', 'Open history');
  }

  function renderComparison(comparison, origin = 'Website comparison') {
    const target = $('#compare-content');
    if (!comparison || typeof comparison !== 'object') { toast('The comparison response was empty.', 'error'); return; }
    const side = data => `<div class="panel"><h3>${esc(hostOf(data && data.url))}</h3>
      <dl class="facts"><dt>Score</dt><dd>${typeof data.score === 'number' ? data.score + '/100' : 'withheld'}</dd>
      <dt>Grade</dt><dd>${esc(data.grade || '—')}</dd><dt>Coverage</dt><dd>${data.coverage ?? '—'}%</dd>
      <dt>Scanned</dt><dd>${esc(data.finishedAt ? timestamp(data.finishedAt) : '—')}</dd></dl></div>`;
    const deltas = Object.entries(comparison.categoryDelta || {}).map(([name, value]) =>
      `<tr><td>${esc(name)}</td><td class="delta ${deltaClass(value)}">${signed(value)}</td></tr>`).join('') || '<tr><td colspan="2">No category deltas were reported.</td></tr>';
    const group = (title, items) => `<div class="panel"><h3>${title} (${items.length})</h3>${issueList(items)}</div>`;
    target.innerHTML = `<div class="section-head"><div><h2>${esc(origin)}</h2><p>${esc(comparison.summary || 'Compared with the same WEBX TEST AI criteria.')}</p></div>
      <button type="button" class="ghost" data-nav="history">Back to history</button></div>
      <div class="compare-grid">${side(comparison.a)}${side(comparison.b)}</div>
      <div class="tiles spaced"><div class="tile"><span>Score change</span><b class="delta ${deltaClass(comparison.scoreDelta)}">${signed(comparison.scoreDelta)}</b></div>
      <div class="tile"><span>Coverage change</span><b class="delta ${deltaClass(comparison.coverageDelta)}">${signed(comparison.coverageDelta)}</b></div>
      <div class="tile"><span>Improved</span><b>${comparison.changes?.improved ?? 0}</b></div>
      <div class="tile"><span>Regressed</span><b>${comparison.changes?.regressed ?? 0}</b></div>
      <div class="tile"><span>Unchanged</span><b>${comparison.changes?.unchanged ?? 0}</b></div></div>
      <div class="panel spaced"><h3>Category deltas</h3>${tableWrap(`<table class="fact-table"><thead><tr><th>Category</th><th>Change</th></tr></thead><tbody>${deltas}</tbody></table>`)}</div>
      <div class="two-col spaced">${group('New issues', comparison.newIssues || [])}${group('Resolved issues', comparison.resolvedIssues || [])}</div>
      <div class="panel spaced">${group('Persistent issues', comparison.persistentIssues || [])}</div>
      <p class="muted spaced">This diff uses WEBX TEST AI's own checks and weights. It is not a search-ranking prediction or a guarantee of real-world behaviour.</p>`;
  }

  function pollCompareJob(path) {
    if (state.compareTimer) { clearTimeout(state.compareTimer); state.compareTimer = null; }
    state.compareJobPath = path;
    state.compareAttempts = 0;
    const poll = async () => {
      if (state.compareJobPath !== path) return;
      try {
        const job = await api(path);
        if (job.status === 'completed') {
          const result = job.report || job.result || job.comparison || job;
          renderComparison(result);
          status('ready', 'Comparison ready');
          return;
        }
        if (['failed', 'timeout', 'cancelled'].includes(job.status)) {
          const message = job.error || 'The comparison could not be completed. Try again with two public addresses.';
          $('#compare-content').innerHTML = `<p class="error">${esc(message)}</p><div class="row-actions"><button type="button" class="ghost" data-nav="scan">Run a scan</button></div>`;
          status('error', 'Comparison failed');
          return;
        }
        $('#compare-content').innerHTML = `<p class="muted">Comparing the two websites… ${esc(cap(job.status || 'queued'))}</p>`;
      } catch (error) {
        $('#compare-content').innerHTML = `<p class="error">${esc(error.message)}</p>`;
        status('error', 'Comparison failed');
        return;
      }
      if (++state.compareAttempts < 60) state.compareTimer = setTimeout(poll, 800);
      else {
        $('#compare-content').innerHTML = empty('Comparison timed out', 'The server took too long. Try again with two small public pages.', 'scan', 'Run a scan');
        status('error', 'Comparison timed out');
      }
    };
    poll();
  }

  function startWebsiteCompare(rawA, rawB) {
    const a = validateTargetInput(rawA, '#compare-a', '#compare-error');
    if (!a) return;
    const b = validateTargetInput(rawB, '#compare-b', '#compare-error');
    if (!b) return;
    if (!$('#compare-authorized')?.checked) {
      $('#compare-error').hidden = false;
      $('#compare-error').textContent = 'Confirm that you own both websites or have written permission to test them.';
      return;
    }
    $('#compare-error').hidden = true;
    if (state.compareTimer) { clearTimeout(state.compareTimer); state.compareTimer = null; }
    status('running', 'Comparison queued');
    api('/compare/websites', { method: 'POST', body: JSON.stringify({ a, b, authorized: true }) })
      .then(created => {
        $('#compare-content').innerHTML = `<p class="muted">Comparison queued. Polling for the result…</p>`;
        // api() owns the /api prefix; the server may return either form.
        const pollPath = String(created.poll || '').replace(/^\/api/, '') || ('/compare/jobs/' + encodeURIComponent(created.id));
        pollCompareJob(pollPath);
      })
      .catch(error => {
        $('#compare-error').hidden = false;
        $('#compare-error').textContent = error.message;
        status('error', 'Comparison failed');
      });
  }

  function scheduleForm(monitor) {
    const schedule = monitor.schedule && typeof monitor.schedule === 'object' ? monitor.schedule : {};
    const frequency = schedule.frequency || 'interval';
    const minutes = Math.max(5, Math.round((schedule.intervalMs || 900000) / 60000));
    const time = schedule.time || '09:00';
    const day = typeof schedule.day === 'number' ? String(schedule.day) : '1';
    return `<details class="monitor-schedule"><summary>Schedule configuration</summary><form data-monitor-schedule="${esc(monitor.id)}">
      <div class="field"><label for="schedule-frequency-${esc(monitor.id)}">Frequency</label><select id="schedule-frequency-${esc(monitor.id)}" data-schedule-field="frequency"><option value="interval" ${frequency === 'interval' ? 'selected' : ''}>Interval</option><option value="daily" ${frequency === 'daily' ? 'selected' : ''}>Daily</option><option value="weekly" ${frequency === 'weekly' ? 'selected' : ''}>Weekly</option></select></div>
      <div class="field"><label for="schedule-interval-${esc(monitor.id)}">Interval (minutes)</label><input id="schedule-interval-${esc(monitor.id)}" data-schedule-field="interval" type="number" min="5" max="1440" step="1" value="${minutes}"></div>
      <div class="field"><label for="schedule-time-${esc(monitor.id)}">Time</label><input id="schedule-time-${esc(monitor.id)}" data-schedule-field="time" type="time" value="${esc(time)}"></div>
      <div class="field"><label for="schedule-day-${esc(monitor.id)}">Weekday</label><select id="schedule-day-${esc(monitor.id)}" data-schedule-field="day">${['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'].map((name, index) => `<option value="${[1, 2, 3, 4, 5, 6, 0][index]}" ${day === String([1, 2, 3, 4, 5, 6, 0][index]) ? 'selected' : ''}>${name}</option>`).join('')}</select></div>
      <div class="row-actions"><button type="submit" class="ghost">Save schedule</button></div></form></details>`;
  }

  function monitorState(monitor) {
    const statusText = String(monitor.status || 'idle').toLowerCase();
    if (/down|fail|error/.test(statusText)) return 'down';
    if (/active|up|ok|healthy/.test(statusText)) return 'active';
    return 'idle';
  }

  function uptimeOf(monitor) {
    const value = Number(monitor.uptime);
    if (!Number.isFinite(value)) return '—';
    return (value <= 1 && value > 0 ? Math.round(value * 100) : Math.round(value)) + '%';
  }

  function scheduleLabel(monitor) {
    const schedule = monitor.schedule && typeof monitor.schedule === 'object' ? monitor.schedule : {};
    if (schedule.frequency === 'daily') return 'daily ' + (schedule.time || '09:00');
    if (schedule.frequency === 'weekly') return 'weekly ' + (schedule.time || '09:00');
    const minutes = Math.round((schedule.intervalMs || monitor.intervalMs || 900000) / 60000);
    return 'every ' + minutes + ' min';
  }

  async function renderMonitorDetail(id) {
    const detail = $('#monitor-detail');
    if (!detail) return;
    detail.innerHTML = '<p class="muted">Loading events and snapshots…</p>';
    try {
      const [eventsData, snapshotsData] = await Promise.all([
        api('/monitors/' + encodeURIComponent(id) + '/events?limit=20'),
        api('/monitors/' + encodeURIComponent(id) + '/snapshots?limit=10')
      ]);
      const events = Array.isArray(eventsData) ? eventsData : eventsData.events || [];
      const snapshots = Array.isArray(snapshotsData) ? snapshotsData : snapshotsData.snapshots || [];
      const eventRows = events.length ? events.map(event => {
        const label = event.change && event.change.summary ? String(event.change.summary).slice(0, 140) : event.type || (event.ok === false ? 'Failed check' : 'Successful check');
        return `<tr><td>${esc(timestamp(event.at || event.createdAt))}</td><td>${esc(label)}</td><td>${event.status ? 'HTTP ' + esc(event.status) : '—'}</td><td>${event.responseMs ? esc(event.responseMs) + ' ms' : '—'}</td><td>${esc(event.error || '')}</td></tr>`;
      }).join('') : '<tr><td colspan="5">No events recorded yet. Use Check now to record the first result.</td></tr>';
      const snapshotRows = snapshots.length ? snapshots.map(snapshot => `<tr><td>${esc(timestamp(snapshot.at))}</td><td>${esc(String(snapshot.hash || '').slice(0, 16))}</td><td>${snapshot.wordCount ?? '—'}</td><td>${snapshot.significant ? 'significant' : snapshot.changed ? 'minor' : 'baseline'}</td><td>${esc(String(snapshot.text || '').slice(0, 120))}</td></tr>`).join('') : '<tr><td colspan="5">No snapshots stored yet. Check now to capture a baseline.</td></tr>';
      detail.innerHTML = `<h3>History for ${esc(hostOf((state.monitors.find(m => m.id === id) || {}).url))}</h3>
        <div class="row-actions"><button type="button" class="ghost" data-monitor-action="check" data-id="${esc(id)}"><svg><use href="#i-refresh"/></svg>Check now</button>
        <button type="button" class="ghost" data-monitor-action="reset" data-id="${esc(id)}">Reset baseline</button></div>
        <h4 class="spaced">Change events</h4>${tableWrap(`<table class="fact-table"><thead><tr><th>Time</th><th>Event</th><th>Status</th><th>Response</th><th>Error</th></tr></thead><tbody>${eventRows}</tbody></table>`, true)}
        <h4 class="spaced">Previous snapshots</h4>${tableWrap(`<table class="fact-table"><thead><tr><th>Time</th><th>Hash</th><th>Words</th><th>Result</th><th>Preview</th></tr></thead><tbody>${snapshotRows}</tbody></table>`, true)}`;
    } catch (error) {
      detail.innerHTML = `<p class="error">${esc(error.message)}</p>`;
    }
  }

  async function renderMonitors() {
    const target = $('#monitor-content');
    try {
      const data = await api('/monitors');
      state.monitors = Array.isArray(data) ? data : data.monitors || [];
    } catch (error) {
      target.innerHTML = `<p class="error">${esc(error.message)}</p><div class="row-actions"><button type="button" class="ghost" data-nav="scan">Run a scan</button></div>`;
      return;
    }
    if (!state.monitors.length) {
      state.selectedMonitor = null;
      target.innerHTML = empty('No monitors yet', 'Add a public URL above to start tracking availability and content changes.', 'scan', 'Run a scan first');
      return;
    }
    if (state.selectedMonitor && !state.monitors.some(monitor => monitor.id === state.selectedMonitor)) state.selectedMonitor = null;
    const rows = state.monitors.map(monitor => {
      const events = Array.isArray(monitor.events) ? monitor.events : [];
      const outage = events.find(event => event.ok === false || /outage|down|fail/i.test(String(event.type || '')));
      return `<tr><td>${esc(hostOf(monitor.url))}</td>
        <td><span class="status-dot" data-state="${esc(monitorState(monitor))}"></span> ${esc(monitor.status || 'idle')}</td>
        <td>${esc(uptimeOf(monitor))}</td><td>${monitor.lastResponseMs ?? '—'}</td>
        <td>${monitor.lastCheckAt ? esc(timestamp(monitor.lastCheckAt)) : '—'}</td>
        <td>${outage ? esc(timestamp(outage.at || outage.createdAt)) : 'none recorded'}</td>
        <td>${esc(scheduleLabel(monitor))}</td>
        <td><button type="button" class="table-button" data-monitor-action="check" data-id="${esc(monitor.id)}">Check now</button>
          <button type="button" class="table-button" data-monitor-action="events" data-id="${esc(monitor.id)}">History</button>
          ${scheduleForm(monitor)}
          <button type="button" class="table-button" data-monitor-action="remove" data-id="${esc(monitor.id)}">Remove</button></td></tr>`;
    }).join('');
    target.innerHTML = `<div class="panel"><h3>Tracked websites</h3>
      ${tableWrap(`<table class="fact-table"><thead><tr><th>Website</th><th>Status</th><th>Uptime</th><th>Response</th><th>Last check</th><th>Last outage</th><th>Schedule</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table>`, true)}</div>
      <div class="panel spaced" id="monitor-detail"></div>`;
    if (state.selectedMonitor) await renderMonitorDetail(state.selectedMonitor);
    else $('#monitor-detail').innerHTML = empty('No monitor selected', 'Choose History on a monitor to review its events and previous snapshots.', 'scan', 'Run a scan');
  }

  async function handleMonitorAction(button) {
    const action = button.dataset.monitorAction;
    const id = button.dataset.id;
    if (!id) return;
    try {
      if (action === 'check') {
        button.disabled = true;
        await api('/monitors/' + encodeURIComponent(id) + '/check', { method: 'POST' });
        toast('Monitor checked.');
      } else if (action === 'events') {
        state.selectedMonitor = id;
        await renderMonitorDetail(id);
        return;
      } else if (action === 'reset') {
        await api('/monitors/' + encodeURIComponent(id) + '/baseline/reset', { method: 'POST' });
        toast('Baseline reset. The next check starts a new comparison.');
      } else if (action === 'remove') {
        if (!window.confirm('Stop monitoring this website?')) return;
        await api('/monitors/' + encodeURIComponent(id), { method: 'DELETE' });
        state.selectedMonitor = null;
        toast('Monitor removed.');
      }
      await renderMonitors();
    } catch (error) { toast(error.message, 'error'); button.disabled = false; }
  }

  async function addMonitor() {
    const url = validateTargetInput($('#monitor-url').value, '#monitor-url', '#monitor-error');
    if (!url) return;
    if (!$('#monitor-authorized')?.checked) {
      return showInputError('Confirm that you own this website or have written permission to monitor it.', '#monitor-url', '#monitor-error');
    }
    const frequency = $('#monitor-frequency').value;
    const minutes = Number($('#monitor-interval').value);
    const intervalMs = Math.round(minutes * 60000);
    if (frequency === 'interval' && (!Number.isFinite(intervalMs) || intervalMs < 300000 || intervalMs > 86400000)) {
      return showInputError('Choose an interval between 5 minutes and 24 hours.', '#monitor-interval', '#monitor-error');
    }
    const payload = { url, frequency, authorized: true };
    if (frequency === 'interval') payload.intervalMs = intervalMs;
    else {
      payload.time = $('#monitor-time').value || '09:00';
      if (frequency === 'weekly') payload.day = Number($('#monitor-day').value);
    }
    try {
      await api('/monitors', { method: 'POST', body: JSON.stringify(payload) });
      $('#monitor-error').hidden = true;
      $('#monitor-url').value = '';
      toast('Monitor added.');
      await renderMonitors();
    } catch (error) { showInputError(error.message, '#monitor-url', '#monitor-error'); }
  }

  function renderPlatform() {
    const target = $('#platform-health');
    target.innerHTML = '<dt>Status</dt><dd>Loading…</dd>';
    api('/health').then(health => {
      state.health = health;
      target.innerHTML = `<dt>Server version</dt><dd>${esc(health.version)}</dd>
        <dt>Integrity</dt><dd>${health.integrity && health.integrity.ok ? 'verified' : 'check failed'}</dd>
        <dt>Private targets</dt><dd>${health.scanner && health.scanner.allowPrivateTargets ? 'allowed' : 'blocked'}</dd>
        <dt>Browser checks</dt><dd>${esc(health.scanner && health.scanner.browserMode || 'off')}</dd>
        <dt>Stored scans</dt><dd>${health.storage ? health.storage.total : '—'}</dd>`;
    }).catch(error => { target.innerHTML = `<dt>Status</dt><dd>${esc(error.message)}</dd>`; });
  }

  function addStage(message) {
    const list = $('#scan-stages');
    const active = list.querySelector('.on');
    if (active) active.classList.replace('on', 'done');
    const item = document.createElement('li');
    item.className = 'on';
    item.textContent = message;
    list.appendChild(item);
  }

  function setScanState(label, kind) {
    const labelEl = $('#scan-state');
    if (labelEl) labelEl.textContent = label;
    if (kind) status(kind, label);
    const states = {
      'Connecting': ['busy', 'Connecting to the scanner...', 'Verifying the WEBX API session.'],
      'Scan queued': ['busy', 'Scan queued...', 'Waiting for an available scanner slot.'],
      'Scanning': ['busy', 'Scanning website...', 'Following the real scanner stages below.'],
      'AI is analyzing results': ['busy', 'AI is analyzing results...', 'Your configured provider is reviewing the findings.'],
      'Preparing explanations': ['busy', 'Preparing report explanations...', 'Built-in rules are writing the findings.'],
      'Scan completed': ['ready', 'Scan complete', 'Your report is ready to review.'],
      'Scan failed': ['error', 'Scan needs attention', 'The scanner reported a failure. Review the message below.'],
      'Scan timed out': ['error', 'Scan timed out', 'The server stopped the scan before it finished.'],
      'Scan cancelled': ['idle', 'Scan cancelled', 'No report was written for this scan.'],
      'Scanner unavailable': ['error', 'Scanner unavailable', 'The WEBX API could not be reached.'],
      'Permission required': ['error', 'Permission required', 'Confirm you own the site or have written permission.']
    };
    const mapped = states[label];
    if (mapped) setRobotState(mapped[0], mapped[1], mapped[2]);
    else if (kind === 'error') setRobotState('error', label || 'Scan needs attention', 'Review the message below.');
    else if (kind === 'running') setRobotState('busy', label || 'Working...', 'Live status from the WEBX scanner.');
  }

  function stopTicker() {
    if (state.ticker) { clearInterval(state.ticker); state.ticker = null; }
    if (state.pollTimer) { clearTimeout(state.pollTimer); state.pollTimer = null; }
    state.jobId = null;
    state.pollFailures = 0;
    $('#scan-cancel').hidden = true;
    $('#scan-form').removeAttribute('aria-busy');
  }

  function renderStages(stages) {
    const list = $('#scan-stages');
    if (!list || !Array.isArray(stages)) return;
    list.innerHTML = '';
    stages.forEach((message, index) => {
      const item = document.createElement('li');
      item.className = index === stages.length - 1 ? 'on' : 'done';
      const text = /writing explanations/i.test(String(message))
        ? (state.aiConfigured ? 'AI is analyzing results...' : 'Preparing report explanations...')
        : message;
      item.textContent = text;
      list.appendChild(item);
    });
  }

  function scanError(message, label = 'Scan failed', kind = 'error') {
    stopTicker();
    setScanState(label, kind);
    setRobotState(kind === 'idle' ? 'idle' : 'error', label, message);
    $('#scan-progress').hidden = true;
    $('#scan-submit').disabled = false;
    const error = $('#scan-error');
    error.hidden = false;
    error.textContent = message;
    $('#scan-retry').hidden = !state.lastUrl;
    toast(message, 'error');
  }

  function finishScan(report) {
    stopTicker();
    setScanState('Scan completed', 'ready');
    $('#scan-progress').hidden = true;
    $('#scan-submit').disabled = false;
    $('#scan-retry').hidden = true;
    state.current = report;
    state.filter = 'all';
    renderAll();
    navigate('results');
    api('/health').then(data => { state.health = data; }).catch(() => {});
    toast('Scan complete.');
  }

  async function pollJob() {
    if (!state.jobId) return;
    try {
      const job = await api('/scans/' + encodeURIComponent(state.jobId));
      if (!state.jobId) return;
      state.pollFailures = 0;
      renderStages(job.stages);
      if (job.status === 'queued') {
        setScanState('Scan queued', 'running');
      } else if (job.status === 'scanning') {
        const stages = Array.isArray(job.stages) ? job.stages : [];
        const lastStage = stages.length ? String(stages[stages.length - 1]) : '';
        if (/writing explanations/i.test(lastStage)) {
          setScanState(state.aiConfigured ? 'AI is analyzing results' : 'Preparing explanations', 'running');
        } else {
          setScanState('Scanning', 'running');
        }
      } else if (job.status === 'completed') {
        setScanState('Scan completed', 'ready');
        finishScan(job.report);
        return;
      } else if (job.status === 'failed') {
        scanError(job.error || 'The scanner reported a failure.', 'Scan failed');
        return;
      } else if (job.status === 'timeout') {
        scanError('The scan timed out before it finished. Try again or increase WEBX_SCAN_TIMEOUT_MS.', 'Scan timed out');
        return;
      } else if (job.status === 'cancelled') {
        scanError('The scan was cancelled.', 'Scan cancelled', 'idle');
        return;
      }
    } catch (failure) {
      if (!state.jobId) return;
      state.pollFailures++;
      const text = String(failure.message || '');
      if (/not found|expired/i.test(text)) {
        scanError('The scanner restarted or this scan expired. Run the scan again.', 'Scan failed');
        return;
      }
      if (state.pollFailures >= 4) {
        scanError('Lost contact with the scanner. Check that the server is still running, then try again.', 'Scanner unavailable');
        return;
      }
    }
    state.pollTimer = setTimeout(pollJob, 700 + Math.min(2400, state.pollFailures * 400));
  }

  async function startScan(rawUrl) {
    const url = validateTargetInput(rawUrl);
    if (!url) return;
    if (!$('#scan-authorized')?.checked) {
      scanError('Confirm that you own this website or have written permission to test it.', 'Permission required');
      return;
    }
    state.lastUrl = url;
    $('#scan-url').value = url;
    $('#scan-error').hidden = true;
    $('#scan-retry').hidden = true;
    stopTicker();
    $('#scan-progress').hidden = false;
    $('#scan-stages').innerHTML = '';
    $('#scan-elapsed').textContent = '0s';
    $('#scan-submit').disabled = true;
    $('#scan-cancel').hidden = false;
    $('#scan-form').setAttribute('aria-busy', 'true');
    setScanState('Connecting', 'running');
    state.started = Date.now();
    state.ticker = setInterval(() => {
      $('#scan-elapsed').textContent = Math.round((Date.now() - state.started) / 1000) + 's';
    }, 1000);

    let created;
    try {
      // Same request in local and authenticated mode: the token (if any) is
      // attached by api(), so there is no second code path to drift.
      created = await api('/scans', { method: 'POST', body: JSON.stringify({ url, authorized: true }) });
    } catch (failure) {
      if (failure.code === 'DOMAIN_NOT_VERIFIED') {
        scanError('Verify ' + (failure.domain || 'the target host') + ' under Domains before scanning it.', 'Verification required');
        return;
      }
      const unavailable = failure.status === 404 || /unavailable|not available|static hosting/i.test(failure.message || '');
      if (unavailable) showApiNotice(failure.message);
      scanError(
        unavailable ? 'Scanning needs the Node.js backend. This hosting serves the interface only, so no scan was started.'
          : 'Could not start the scan: ' + failure.message,
        unavailable ? 'Scanner unavailable' : 'Scan failed'
      );
      return;
    }
    state.jobId = created.id;
    setScanState('Scan queued', 'running');
    pollJob();
  }

  async function cancelScan() {
    if (!state.jobId) return;
    const id = state.jobId;
    if (state.pollTimer) { clearTimeout(state.pollTimer); state.pollTimer = null; }
    state.jobId = null;
    try { await api('/scans/' + encodeURIComponent(id), { method: 'DELETE' }); } catch {}
    scanError('The scan was cancelled.', 'Scan cancelled', 'idle');
  }

  function startFromHero(rawUrl) {
    const url = validateTargetInput(rawUrl, '#hero-url', '#hero-error');
    if (!url) return;
    $('#hero-error').hidden = true;
    navigate('scan');
    $('#scan-url').value = url;
    const confirmBox = $('#scan-authorized');
    if (confirmBox) {
      confirmBox.focus();
      toast('Confirm you have permission to test this website, then start the scan.');
    }
  }

  async function renderDashboard() {
    const target = $('#dash-stats');
    const stats = (state.health && state.health.storage) || {};
    let latest = state.current;
    try {
      const data = await api('/history?limit=5');
      state.history = data.scans || [];
      if (!latest && state.history.length) latest = await api('/scan/' + encodeURIComponent(state.history[0].id));
    } catch { /* the dashboard still renders stored summaries */ }
    state.current = state.current || latest;
    let monitors = [];
    let recentEvents = [];
    try {
      const data = await api('/monitors');
      monitors = Array.isArray(data) ? data : data.monitors || [];
      const batches = await Promise.all(monitors.slice(0, 3).map(monitor =>
        api('/monitors/' + encodeURIComponent(monitor.id) + '/events?limit=5')
          .then(payload => Array.isArray(payload) ? payload : payload.events || [])
          .catch(() => [])));
      recentEvents = batches.flat().sort((a, b) => (b.at || 0) - (a.at || 0)).slice(0, 5);
    } catch { /* monitoring is optional on a fresh installation */ }
    const averageUptime = monitors.length
      ? Math.round(monitors.reduce((sum, monitor) => {
        const value = Number(monitor.uptime);
        return sum + (Number.isFinite(value) ? (value <= 1 && value > 0 ? value * 100 : value) : 0);
      }, 0) / monitors.length) + '%'
      : '—';
    target.innerHTML = `<div class="stat"><span>Stored scans</span><b class="num">${stats.total ?? 0}</b></div>
      <div class="stat"><span>Average score</span><b class="num">${stats.averageScore ?? '—'}<small> /100</small></b></div>
      <div class="stat"><span>High-severity findings</span><b class="num">${stats.highIssues ?? 0}</b></div>
      <div class="stat"><span>Last scan</span><b class="stat-inline">${stats.lastScanAt ? esc(timestamp(stats.lastScanAt)) : '—'}</b></div>
      <div class="stat"><span>Active monitors</span><b class="num">${monitors.length}</b></div>
      <div class="stat"><span>Average uptime</span><b class="num">${averageUptime}</b></div>`;
    const latestPanel = $('#dash-latest');
    if (!latest) {
      latestPanel.innerHTML = empty('No assessments yet', 'Run your first scan to see the quality score and category breakdown.', 'scan');
    } else {
      latestPanel.innerHTML = `<h3>Latest: ${esc(hostOf(latest.url))}</h3>
        <div class="cat-row lead"><div>Overall score<em>${esc(latest.grade)}, ${latest.coverage}% coverage</em></div>
        ${bar(typeof latest.score === 'number' ? latest.score : 0, colorFor(latest.score))}<b>${latest.score ?? '—'}</b></div>
        <div class="cat-row"><div>Issues<em>${latest.issues.length} failed checks</em></div>${bar(Math.min(100, latest.issues.length * 8), 'var(--warn)')}<b>${latest.issues.length}</b></div>
        <div class="row-actions"><button type="button" class="ghost" data-nav="results">Open results</button><button type="button" class="ghost" data-nav="report">View report</button></div>`;
      applyBars(latestPanel);
    }
    const activity = $('#dash-history');
    if (!(state.history || []).length) {
      activity.innerHTML = `<p class="muted">No recent activity. <button type="button" class="table-button" data-nav="scan">Run a scan</button></p>`;
    } else {
      activity.innerHTML = `<div class="list-rows">${state.history.slice(0, 5).map(item => `<div class="list-row"><span>${esc(hostOf(item.url))}<span class="sub">${esc(timestamp(item.finishedAt))}</span></span><span>${item.score ?? '—'}</span></div>`).join('')}</div>`;
    }
    const monitorPanel = $('#dash-monitors');
    monitorPanel.innerHTML = monitors.length
      ? `<div class="list-rows">${monitors.slice(0, 4).map(monitor => `<div class="list-row"><span><span class="status-dot" data-state="${monitorState(monitor)}"></span> ${esc(hostOf(monitor.url))}<span class="sub">${esc(scheduleLabel(monitor))}</span></span><span>${uptimeOf(monitor)} · ${monitor.lastResponseMs ?? '—'} ms</span></div>`).join('')}</div>
        <div class="row-actions"><button type="button" class="table-button" data-nav="monitors">Open monitoring</button></div>`
      : `<p class="muted">No monitors configured yet.</p><div class="row-actions"><button type="button" class="table-button" data-nav="monitors">Add a monitor</button></div>`;
    const outages = recentEvents.filter(event => event.ok === false || /outage|down|fail/i.test(String(event.type || ''))).slice(0, 3);
    const changes = recentEvents.filter(event => event.change && (event.change.changed || event.change.significant) || /change/i.test(String(event.type || ''))).slice(0, 3);
    $('#dash-outages').innerHTML = `<h4>Recent outages</h4>` + (outages.length
      ? `<div class="list-rows">${outages.map(event => `<div class="list-row"><span>${esc(event.error || event.type || 'Failed check')}</span><span class="sub">${esc(timestamp(event.at))}</span></div>`).join('')}</div>`
      : `<p class="muted">No outages recorded.</p>`);
    $('#dash-changes').innerHTML = `<h4 class="spaced">Detected changes</h4>` + (changes.length
      ? `<div class="list-rows">${changes.map(event => `<div class="list-row"><span>${esc(event.change && event.change.summary ? event.change.summary : 'Content change')}</span><span class="sub">${esc(timestamp(event.at))}</span></div>`).join('')}</div>`
      : `<p class="muted">No content changes recorded.</p>`);
    const issues = latest && Array.isArray(latest.issues) ? latest.issues.slice(0, 3) : [];
    $('#dash-issues').innerHTML = `<h4 class="spaced">Recent issues</h4>` + (issues.length
      ? `<div class="list-rows">${issues.map(issue => `<div class="list-row"><span>${esc(issue.name)}<span class="sub">${esc(issue.cat)}</span></span><span>${esc(cap(issue.sev))}</span></div>`).join('')}</div>`
      : `<p class="muted">No issues reported in the latest scan. <button type="button" class="table-button" data-nav="scan">Scan another site</button></p>`);
  }

  function renderAll() {
    renderResults();
    categoryView('#a11y-content', ['Accessibility'], 'Accessibility');
    renderSeo();
    renderPerformance();
    renderMobile();
    renderSecurity();
    renderDomain();
    renderLinks();
    renderReport();
    renderDashboard();
    renderHistory();
  }

  function providerState(connection) {
    if (!connection) return { key: 'missing', label: 'Not configured' };
    if (connection.status === 'verified') return { key: 'verified', label: 'Verified' };
    if (connection.status === 'error') return { key: 'error', label: 'Error' };
    return { key: 'configured', label: 'Configured' };
  }

  function renderProviders() {
    const target = $('#provider-list');
    if (!target) return;
    if (!state.providers) {
      target.innerHTML = '<p class="muted">Loading provider connections…</p>';
      return;
    }
    target.innerHTML = state.providers.providers.map(provider => {
      const connection = provider.connection;
      const status = providerState(connection);
      const model = connection && connection.model ? connection.model : '';
      const busy = state.providerBusy === provider.id;
      const updated = connection && connection.updatedAt ? `<p class="hint">Last updated ${esc(timestamp(connection.updatedAt))}${connection.verifiedAt ? ' · verified ' + esc(timestamp(connection.verifiedAt)) : ''}</p>` : '';
      const error = connection && connection.lastError ? `<p class="error provider-error">${esc(connection.lastError)}</p>` : '';
      return `<form class="panel provider-card" data-provider-form="${esc(provider.id)}">
        <div class="provider-head">
          <div><h3>${esc(provider.label)}</h3><p class="muted">Official API · <a href="${esc(provider.docs)}" target="_blank" rel="noopener noreferrer">documentation</a></p></div>
          <span class="provider-status" data-state="${esc(status.key)}">${esc(status.label)}</span>
        </div>
        <div class="field">
          <label for="provider-model-${esc(provider.id)}">Model (optional)</label>
          <input id="provider-model-${esc(provider.id)}" name="model" type="text" value="${esc(model)}" placeholder="${esc(provider.defaultModel)}" autocomplete="off" spellcheck="false">
        </div>
        <div class="field">
          <label for="provider-key-${esc(provider.id)}">API key</label>
          <input id="provider-key-${esc(provider.id)}" name="apiKey" type="password" autocomplete="new-password" spellcheck="false" placeholder="${connection ? 'Saved key — enter a new key to replace it' : esc(provider.keyPlaceholder)}">
          <p class="hint">Write-only. The saved key is never displayed or returned by the server.</p>
        </div>
        ${error}${updated}
        <div class="row-actions">
          <button type="submit" class="primary" ${busy ? 'disabled aria-busy="true"' : ''}>Save key</button>
          <button type="button" class="ghost" data-provider-test="${esc(provider.id)}" ${!connection || busy ? 'disabled' : ''}>Test connection</button>
          <button type="button" class="ghost danger" data-provider-remove="${esc(provider.id)}" ${!connection || busy ? 'disabled' : ''}>Remove</button>
        </div>
      </form>`;
    }).join('');
  }

  async function loadProviders() {
    try {
      state.providers = await api('/providers');
      renderProviders();
    } catch (error) {
      const target = $('#provider-list');
      if (target) target.innerHTML = `<p class="error">${esc(error.message)}</p>`;
    }
  }

  async function saveProvider(form) {
    const provider = form.dataset.providerForm;
    const model = form.querySelector('[name="model"]').value.trim();
    const apiKey = form.querySelector('[name="apiKey"]').value.trim();
    if (!apiKey && !(state.providers && state.providers.providers.find(item => item.id === provider && item.connection))) {
      toast('Enter an API key for this provider.', 'error');
      return;
    }
    state.providerBusy = provider;
    renderProviders();
    try {
      const result = await api('/providers/' + encodeURIComponent(provider), {
        method: 'PUT',
        body: JSON.stringify({ apiKey, model })
      });
      toast(result.connection && result.connection.model ? 'Provider saved.' : 'Provider key saved.');
      state.providers = await api('/providers');
      state.aiConfigured = (state.providers.providers || []).some(item => Boolean(item && item.connection));
    } catch (error) {
      toast(error.message, 'error');
    } finally {
      state.providerBusy = null;
      renderProviders();
    }
  }

  async function testProvider(provider) {
    state.providerBusy = provider;
    renderProviders();
    showActivity('Checking your AI provider...', 'Contacting the official model-list endpoint with the saved key.');
    setRobotState('busy', 'Checking your AI provider...', 'The provider key is being verified server-side.');
    try {
      const result = await api('/providers/' + encodeURIComponent(provider) + '/test', { method: 'POST' });
      toast(result.ok ? 'Connection verified.' : result.error || 'The provider rejected this key.', result.ok ? 'info' : 'error');
      if (result.ok) {
        showActivity('Provider verified', 'The saved key can reach the official API.', 'ok');
        setRobotState('ready', 'AI provider verified', 'Report explanations can use your configured provider.');
      } else {
        showActivity('Provider check failed', result.error || 'The provider rejected this key.', 'error');
        setRobotState('error', 'AI provider needs attention', result.error || 'The provider rejected this key.');
      }
      state.providers = await api('/providers');
      state.aiConfigured = (state.providers.providers || []).some(item => Boolean(item && item.connection));
    } catch (error) {
      showActivity('Provider check needs attention', error.message, 'error');
      setRobotState('error', 'AI provider needs attention', error.message);
      toast(error.message, 'error');
    } finally {
      state.providerBusy = null;
      renderProviders();
    }
  }

  async function removeProvider(provider) {
    if (!window.confirm('Remove this provider key? Report explanations will use the built-in fallback.')) return;
    state.providerBusy = provider;
    renderProviders();
    try {
      await api('/providers/' + encodeURIComponent(provider), { method: 'DELETE' });
      toast('Provider key removed.');
      state.providers = await api('/providers');
      state.aiConfigured = (state.providers.providers || []).some(item => Boolean(item && item.connection));
    } catch (error) {
      toast(error.message, 'error');
    } finally {
      state.providerBusy = null;
      renderProviders();
    }
  }

  function domainStatus(record) {
    const status = String((record && record.status) || 'pending');
    if (status === 'verified') return { grade: 'present', label: 'Verified' };
    if (status === 'expired') return { grade: 'missing', label: 'Expired' };
    if (status === 'revoked') return { grade: 'missing', label: 'Revoked' };
    return { grade: 'weak', label: 'Verification pending' };
  }

  async function loadDomains() {
    const target = $('#domain-list');
    if (!target) return;
    target.innerHTML = '<p class="muted">Loading domain proofs…</p>';
    try {
      const data = await api('/domains');
      state.domains = Array.isArray(data) ? data : data.domains || [];
      state.domainPolicy = data && data.policy ? data.policy : null;
      renderDomainList();
    } catch (error) {
      target.innerHTML = `<p class="error">${esc(error.message)}</p>`;
    }
  }

  function renderDomainList() {
    const target = $('#domain-list');
    if (!target) return;
    if (!state.domains.length) {
      target.innerHTML = empty('No domains verified', 'Add a domain, publish the proof, then verify it before scanning.', 'scan', 'Open scanner');
      return;
    }
    target.innerHTML = state.domains.map(record => {
      const stateLabel = domainStatus(record);
      const method = record.method === 'html' ? 'HTML file proof' : 'DNS TXT proof';
      const scope = record.scope === 'domain' ? 'includes subdomains' : 'this host only';
      const challenge = record.method === 'html'
        ? `<dt>File URL</dt><dd><code>${esc('https://' + record.host + '/.well-known/webx-verify.txt')}</code></dd>
           <dt>File content</dt><dd><code>${esc(record.token)}</code></dd>`
        : `<dt>TXT name</dt><dd><code>${esc('_webx-verify.' + record.host)}</code></dd>
           <dt>TXT value</dt><dd><code>${esc(record.token)}</code></dd>`;
      const verifyButton = ['verified', 'revoked'].includes(record.status)
        ? ''
        : `<button type="button" class="ghost" data-domain-verify="${esc(record.id)}">Verify now</button>`;
      const revokeButton = record.status === 'revoked'
        ? ''
        : `<button type="button" class="ghost danger" data-domain-revoke="${esc(record.id)}">Revoke</button>`;
      return `<div class="panel spaced domain-card">
        <div class="section-head">
          <div><h3>${esc(record.host)}</h3><p class="muted">${esc(method)} · ${esc(scope)}</p></div>
          <span class="grade" data-grade="${stateLabel.grade}">${esc(stateLabel.label)}</span>
        </div>
        <dl class="facts">${challenge}
          <dt>Created</dt><dd>${esc(timestamp(record.createdAt))}</dd>
          ${record.verifiedAt ? `<dt>Verified</dt><dd>${esc(timestamp(record.verifiedAt))}</dd>` : ''}
          ${record.expiresAt ? `<dt>Expires</dt><dd>${esc(timestamp(record.expiresAt))}</dd>` : ''}
          ${record.consent && record.consent.at ? `<dt>Consent recorded</dt><dd>${esc(timestamp(record.consent.at))}</dd>` : ''}
        </dl>
        ${record.lastError ? `<p class="error spaced">${esc(record.lastError)}</p>` : ''}
        <div class="row-actions">${verifyButton}${revokeButton}</div>
      </div>`;
    }).join('');
  }

  async function createDomain(event) {
    event.preventDefault();
    const host = ($('#domain-host').value || '').trim();
    const method = $('#domain-method').value;
    const scope = method === 'dns' && $('#domain-subdomains')?.checked ? 'domain' : 'host';
    const error = $('#domain-error');
    if (!host) {
      error.hidden = false;
      error.textContent = 'Enter the domain you want to verify.';
      $('#domain-host').focus();
      return;
    }
    if (!$('#domain-authorized')?.checked) {
      error.hidden = false;
      error.textContent = 'Confirm that you own this domain or are authorized to manage it.';
      $('#domain-authorized').focus();
      return;
    }
    error.hidden = true;
    try {
      const data = await api('/domains', { method: 'POST', body: JSON.stringify({ host, method, scope, authorized: true }) });
      $('#domain-host').value = '';
      $('#domain-authorized').checked = false;
      const subdomains = $('#domain-subdomains');
      if (subdomains) subdomains.checked = false;
      toast(data.created ? 'Verification challenge created. Publish the proof, then verify.' : 'This domain is already verified.');
      await loadDomains();
    } catch (failure) {
      error.hidden = false;
      error.textContent = failure.message;
    }
  }

  async function verifyDomainRecord(id) {
    const button = document.querySelector('[data-domain-verify="' + id + '"]');
    if (button) { button.disabled = true; button.setAttribute('aria-busy', 'true'); }
    try {
      const data = await api('/domains/' + encodeURIComponent(id) + '/verify', { method: 'POST' });
      toast(data.ok ? 'Domain verified. Scans are now allowed.' : 'Proof not found yet. Publish it, then try again.', data.ok ? 'info' : 'error');
    } catch (error) {
      toast(error.message, 'error');
    } finally {
      await loadDomains();
    }
  }

  async function revokeDomainRecord(id) {
    const record = state.domains.find(item => item.id === id);
    const label = record ? record.host : 'this domain';
    if (!window.confirm('Revoke verification for ' + label + '? Scans and monitors for it will be refused.')) return;
    try {
      await api('/domains/' + encodeURIComponent(id), { method: 'DELETE' });
      toast('Verification revoked.');
      await loadDomains();
    } catch (error) {
      toast(error.message, 'error');
    }
  }

  async function loadSettings() {
    $('#auth-token').value = state.token;
    try {
      const [data, health] = await Promise.all([api('/settings'), api('/health')]);
      state.settings = data.settings;
      state.health = health;
      for (const key of Object.keys(data.settings)) {
        const input = $('#set-' + key);
        if (input) input.value = data.settings[key];
      }
      $('#settings-health').innerHTML = `<dt>Server version</dt><dd>${esc(health.version)}</dd>
        <dt>Integrity</dt><dd>${health.integrity.ok ? 'verified' : 'check failed'}</dd>
        <dt>Private targets</dt><dd>${health.scanner.allowPrivateTargets ? 'allowed' : 'blocked'}</dd>
        <dt>Browser checks</dt><dd>${esc(health.scanner.browserMode)}</dd>
        <dt>Stored scans</dt><dd>${health.storage.total}</dd>`;
    } catch (error) { $('#settings-error').hidden = false; $('#settings-error').textContent = error.message; }
  }

  async function loadLatest() {
    try {
      if (!state.current) {
        const data = await api('/history?limit=1');
        if (data.scans && data.scans.length) state.current = await api('/scan/' + encodeURIComponent(data.scans[0].id));
      }
    } catch { /* a fresh installation has no reports yet */ }
  }

  function wire() {
    wireAdGate();
    const authForm = $('#email-auth-form');
    if (authForm) authForm.addEventListener('submit', handleEmailAuth);
    const modeToggle = $('#auth-mode-toggle');
    if (modeToggle) {
      modeToggle.addEventListener('click', () => {
        setAuthMode(state.authMode === 'signup' ? 'signin' : state.authMode === 'reset' ? 'signin' : 'signup');
      });
    }
    const forgot = $('#auth-forgot');
    if (forgot) forgot.addEventListener('click', () => setAuthMode('reset'));
    const passwordToggle = $('#auth-password-toggle');
    if (passwordToggle) {
      passwordToggle.addEventListener('click', () => {
        const input = $('#auth-password');
        const icon = $('#auth-password-icon');
        if (!input) return;
        const show = input.type === 'password';
        input.type = show ? 'text' : 'password';
        passwordToggle.setAttribute('aria-pressed', String(show));
        passwordToggle.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
        if (icon) icon.setAttribute('href', show ? '#i-eye-off' : '#i-eye');
      });
    }
    ['auth-email', 'auth-password', 'auth-name'].forEach(id => {
      const input = $('#' + id);
      if (!input) return;
      input.addEventListener('input', () => {
        input.removeAttribute('aria-invalid');
        const error = $('#auth-error');
        if (error) { error.hidden = true; error.textContent = ''; }
      });
    });
    const resend = $('#verify-resend');
    if (resend) resend.addEventListener('click', handleResendVerification);
    document.addEventListener('submit', event => {
      const providerForm = event.target.closest('[data-provider-form]');
      if (!providerForm) return;
      event.preventDefault();
      saveProvider(providerForm);
    });
    document.addEventListener('click', event => {
      const test = event.target.closest('[data-provider-test]');
      if (test) { event.preventDefault(); testProvider(test.dataset.providerTest); return; }
      const remove = event.target.closest('[data-provider-remove]');
      if (remove) { event.preventDefault(); removeProvider(remove.dataset.providerRemove); return; }
      const verifyDomain = event.target.closest('[data-domain-verify]');
      if (verifyDomain) { event.preventDefault(); verifyDomainRecord(verifyDomain.dataset.domainVerify); return; }
      const revokeDomain = event.target.closest('[data-domain-revoke]');
      if (revokeDomain) { event.preventDefault(); revokeDomainRecord(revokeDomain.dataset.domainRevoke); }
    });
    // Delegation is deliberate: nav buttons injected into tables and empty states
    // are created after load and would be inert with per-element binding.
    document.addEventListener('click', async event => {
      const google = event.target.closest('#google-signin');
      if (google) { await handleGoogleSignIn(event); return; }
      const signout = event.target.closest('#signout-link');
      if (signout) { await handleSignOut(event); return; }
      const nav = event.target.closest('[data-nav]');
      if (nav) {
        event.preventDefault();
        navigate(nav.dataset.nav);
        return;
      }
      const monitorAction = event.target.closest('[data-monitor-action]');
      if (monitorAction) { event.preventDefault(); withAd('monitor action', () => handleMonitorAction(monitorAction)); return; }
      const open = event.target.closest('[data-open]');
      if (open) {
        withAd('open report', async () => {
          state.current = await api('/scan/' + encodeURIComponent(open.dataset.open));
          renderAll();
          navigate('results');
        });
        return;
      }
      const pdf = event.target.closest('[data-history-pdf]');
      if (pdf) { withAd('PDF report', () => downloadReport(pdf.dataset.historyPdf)); return; }
      if (event.target.closest('#history-compare')) {
        if (state.historySelection.length !== 2) return;
        withAd('stored report comparison', async () => {
          const comparison = await api('/history/compare?a=' + encodeURIComponent(state.historySelection[0]) + '&b=' + encodeURIComponent(state.historySelection[1]));
          navigate('compare');
          renderComparison(comparison, 'Stored scan comparison');
        });
        return;
      }
      const del = event.target.closest('[data-delete]');
      if (del) {
        withAd('delete scan', async () => {
          await api('/scan/' + encodeURIComponent(del.dataset.delete), { method: 'DELETE' });
          if (state.current && state.current.id === del.dataset.delete) state.current = null;
          state.historySelection = state.historySelection.filter(id => id !== del.dataset.delete);
          toast('Scan deleted.');
          renderHistory(); renderAll();
        });
        return;
      }
      const filter = event.target.closest('[data-filter]');
      if (filter) { state.filter = filter.dataset.filter; renderResults(); }
    });
    document.addEventListener('submit', async event => {
      const form = event.target.closest('[data-monitor-schedule]');
      if (!form) return;
      event.preventDefault();
      const id = form.dataset.monitorSchedule;
      const field = name => form.querySelector('[data-schedule-field="' + name + '"]');
      const frequency = field('frequency').value;
      const payload = { frequency };
      if (frequency === 'interval') payload.intervalMs = Math.max(300000, Math.min(86400000, Number(field('interval').value) * 60000));
      else {
        payload.time = field('time').value || '09:00';
        if (frequency === 'weekly') payload.day = Number(field('day').value);
      }
      withAd('save monitor schedule', async () => {
        await api('/monitors/' + encodeURIComponent(id) + '/schedule', { method: 'PUT', body: JSON.stringify(payload) });
        toast('Schedule saved.');
        await renderMonitors();
      });
    });
    document.addEventListener('change', event => {
      const select = event.target;
      if (select.id === 'link-type') { state.links.type = select.value; renderLinkTable(); }
      if (select.id === 'link-status') { state.links.status = select.value; renderLinkTable(); }
      if (select.id === 'link-source') { state.links.source = select.value; renderLinkTable(); }
      if (select.id === 'history-sort') { state.historySort = select.value; renderHistoryTable(); }
      const checkbox = event.target.closest('[data-history-select]');
      if (checkbox) {
        const id = checkbox.dataset.historySelect;
        const index = state.historySelection.indexOf(id);
        if (checkbox.checked && index === -1) {
          if (state.historySelection.length >= 2) {
            checkbox.checked = false;
            toast('Select at most two scans to compare.', 'error');
            return;
          }
          state.historySelection.push(id);
        } else if (!checkbox.checked && index >= 0) state.historySelection.splice(index, 1);
        updateHistorySelectionUI();
      }
    });
    document.addEventListener('input', event => {
      if (event.target.id === 'link-search') { state.links.query = event.target.value; renderLinkTable(); }
      if (event.target.id === 'history-search') { state.historyQuery = event.target.value; renderHistoryTable(); }
    });
    $('#quick-scan').addEventListener('click', () => {
      navigate('scan');
      $('#scan-url').focus();
    });
    $('#hero-form').addEventListener('submit', event => {
      event.preventDefault();
      withAd('new scan', () => startFromHero($('#hero-url').value));
    });
    $('#hero-url').addEventListener('input', () => { $('#hero-error').hidden = true; });
    $('#scan-form').addEventListener('submit', event => {
      event.preventDefault();
      withAd('new scan', () => startScan($('#scan-url').value));
    });
    $('#scan-url').addEventListener('input', () => {
      $('#scan-error').hidden = true;
      $('#scan-retry').hidden = true;
    });
    $('#scan-cancel').addEventListener('click', () => withAd('cancel scan', cancelScan));
    $('#scan-retry').addEventListener('click', () => withAd('retry scan', () => startScan(state.lastUrl)));
    const domainForm = $('#domain-form');
    if (domainForm) domainForm.addEventListener('submit', createDomain);
    $('#monitor-form').addEventListener('submit', event => { event.preventDefault(); withAd('add monitor', addMonitor); });
    $('#compare-form').addEventListener('submit', event => {
      event.preventDefault();
      withAd('website comparison', () => startWebsiteCompare($('#compare-a').value, $('#compare-b').value));
    });
    $('#history-clear').addEventListener('click', () => withAd('clear history', async () => {
      if (!window.confirm('Delete all stored scans? This cannot be undone.')) return;
      await api('/history', { method: 'DELETE' });
      state.current = null;
      state.history = [];
      state.historySelection = [];
      toast('History cleared.');
      renderAll();
    }));
    $('#report-download').addEventListener('click', event => {
      if (!state.current) return;
      event.preventDefault();
      withAd('PDF report', () => downloadReport(state.current.id));
    });
    $('#settings-form').addEventListener('submit', event => {
      event.preventDefault();
      withAd('save settings', async () => {
        const patch = {};
        for (const key of ['crawlDepth', 'maxPages', 'maxLinks', 'concurrency']) patch[key] = $('#set-' + key).value;
        try {
          const data = await api('/settings', { method: 'PUT', body: JSON.stringify(patch) });
          state.settings = data.settings;
          const notice = $('#settings-status');
          notice.hidden = false;
          notice.textContent = 'Settings saved.';
          $('#settings-error').hidden = true;
        } catch (error) {
          const notice = $('#settings-error');
          notice.hidden = false;
          notice.textContent = error.message;
        }
      });
    });
    $('#settings-reset').addEventListener('click', () => withAd('reset settings', async () => {
      const data = await api('/settings/reset', { method: 'POST' });
      state.settings = data.settings;
      for (const key of Object.keys(data.settings)) $('#set-' + key).value = data.settings[key];
      toast('Defaults restored.');
    }));
    $('#token-save').addEventListener('click', () => withAd('save access token', () => {
      state.token = $('#auth-token').value.trim();
      if (state.token) sessionStorage.setItem('webx.token', state.token);
      else sessionStorage.removeItem('webx.token');
      toast(state.token ? 'Token saved for this browser session.' : 'Token removed.');
    }));
    window.addEventListener('hashchange', () => {
      const target = location.hash.slice(1) || 'dashboard';
      if (target !== state.currentView) navigate(target, { syncHash: false });
    });
  }

  async function startApp() {
    if (!signedIn() || state.started) return;
    if (state.firebaseUser && !state.firebaseUser.emailVerified) {
      state.authNotice = { kind: 'ok', text: 'Verify your email address before opening the workspace.' };
      status('idle', 'Verification required');
      setAuthRobot('idle', 'Verify your email to unlock the workspace.');
      navigate('login');
      renderLogin();
      return;
    }
    state.started = true;
    bootStatus('Preparing your workspace...');
    setRobotState('busy', 'Connecting to the WEBX scanner...', 'Verifying your session with the server.');
    try {
      state.session = await api('/session');
      state.health = await api('/health');
      status('ready', 'Scanner ready');
      const user = state.googleUser;
      setRobotState('ready', 'WEBX AI is ready', user && user.email ? 'Signed in as ' + user.email + '.' : 'Signed in and waiting for your next scan.');
    } catch (error) {
      toast('Could not reach the scanner API: ' + error.message, 'error');
      status('error', 'API unavailable');
      setRobotState('error', 'Scanner API unavailable', error.message);
      showActivity('Scanner API unavailable', error.message, 'error');
      const healthUrl = API_BASE ? API_BASE + '/api/health' : '/api/health';
      showApiNotice('The scanner API could not be reached at ' + healthUrl + '. Static-only hosting serves the interface but cannot run scans, monitors or PDF generation. Run the Node.js backend and set WEBX_CONFIG.apiBase in config.js to its HTTPS origin.');
    }
    await loadAccount();
    await loadAiAvailability();
    await loadLatest();
    renderAll();
    const active = state.currentView || 'dashboard';
    if (active === 'history') renderHistory();
    if (active === 'monitors') renderMonitors();
    if (active === 'platform') renderPlatform();
    if (active === 'ai') loadProviders();
  }

  async function init() {
    bootStatus('Initializing WEBX AI...');
    const bootSafety = window.setTimeout(hideBoot, 9000);
    try {
      wire();
      await loadAuthSession();
      navigate(location.hash.slice(1) || 'dashboard');
      if (!signedIn()) {
        status('idle', 'Scanner idle');
        setAuthRobot('idle', 'WEBX AI is ready to verify you.');
        renderLogin();
        return;
      }
      await startApp();
    } catch (error) {
      console.error('WEBX initialization failed:', (error && error.message) || 'unknown');
      bootStatus('The interface could not finish loading.');
      toast('The interface could not finish loading. Reload the page or check the console.', 'error');
    } finally {
      window.clearTimeout(bootSafety);
      hideBoot();
    }
  }

  init();
})();

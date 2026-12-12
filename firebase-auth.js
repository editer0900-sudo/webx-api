// Firebase Authentication + Realtime Database bridge for the existing SPA.
// The web configuration below is public by design. No service-account key,
// OAuth client secret, password, or ID token is stored in this file.
import { initializeApp } from 'https://www.gstatic.com/firebasejs/13.4.0/firebase-app.js';
import {
  getAuth,
  setPersistence,
  browserLocalPersistence,
  browserSessionPersistence,
  onAuthStateChanged,
  getRedirectResult,
  signInWithPopup,
  signInWithRedirect,
  GoogleAuthProvider,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  updateProfile,
  sendEmailVerification,
  sendPasswordResetEmail,
  signOut
} from 'https://www.gstatic.com/firebasejs/13.4.0/firebase-auth.js';
import {
  getDatabase,
  ref,
  set,
  remove,
  onDisconnect,
  onValue,
  serverTimestamp
} from 'https://www.gstatic.com/firebasejs/13.4.0/firebase-database.js';

const firebaseConfig = {
  apiKey: 'AIzaSyCwfKCt6kSNZ_lDD4Fy-Hu1jaMdbUTwnlU',
  authDomain: 'webxtestai.firebaseapp.com',
  databaseURL: 'https://webxtestai-default-rtdb.asia-southeast1.firebasedatabase.app',
  projectId: 'webxtestai',
  storageBucket: 'webxtestai.firebasestorage.app',
  messagingSenderId: '408027434055',
  appId: '1:408027434055:web:c03dd92a661d0976947562'
};

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);
const db = getDatabase(app);

let presence = null;
let redirectError = null;

function rememberPreference() {
  try {
    return localStorage.getItem('webx.remember') === '0' ? false : true;
  } catch {
    return true;
  }
}

const initialPersistence = rememberPreference() ? browserLocalPersistence : browserSessionPersistence;
const ready = setPersistence(auth, initialPersistence).catch(error => {
  // Private browsing or blocked storage: the session may not survive a reload.
  console.warn('Firebase persistence unavailable:', (error && error.code) || 'unknown');
});

const redirectSettled = getRedirectResult(auth).catch(error => {
  redirectError = error;
});

const friendlyMessages = {
  'auth/invalid-email': 'Enter a valid email address.',
  'auth/missing-password': 'Enter your password.',
  'auth/weak-password': 'Use a password with at least 8 characters.',
  'auth/email-already-in-use': 'An account already exists for this email. Sign in instead.',
  'auth/invalid-credential': 'Email or password is incorrect.',
  'auth/wrong-password': 'Email or password is incorrect.',
  'auth/user-not-found': 'Email or password is incorrect.',
  'auth/user-disabled': 'This account has been disabled.',
  'auth/too-many-requests': 'Too many attempts. Wait a few minutes and try again.',
  'auth/popup-closed-by-user': 'Google sign-in was cancelled.',
  'auth/cancelled-popup-request': 'Google sign-in was cancelled.',
  'auth/popup-blocked': 'Allow popups for this site, then try Google sign-in again.',
  'auth/account-exists-with-different-credential': 'An account already exists with this email using a different sign-in method. Sign in with that method first.',
  'auth/network-request-failed': 'Network error. Check your connection and try again.',
  'auth/operation-not-allowed': 'This sign-in method is not enabled in Firebase.',
  'auth/unauthorized-domain': 'This domain is not authorized in Firebase Authentication. Add it in Firebase Console, then try again.',
  'auth/requires-recent-login': 'Please sign in again to continue.',
  'auth/invalid-api-key': 'Firebase is not configured correctly for this site.',
  'auth/app-not-authorized': 'Firebase is not authorized for this domain.',
  'auth/internal-error': 'Firebase could not complete the request. Try again.'
};

function friendlyError(error) {
  const code = error && error.code ? String(error.code) : '';
  if (friendlyMessages[code]) return friendlyMessages[code];
  return 'Sign-in could not be completed. Please try again.';
}

function normalize(user) {
  if (!user) return null;
  return {
    uid: user.uid,
    name: user.displayName || user.email || 'Account',
    email: user.email || '',
    picture: user.photoURL || '',
    emailVerified: Boolean(user.emailVerified)
  };
}

function newConnectionId() {
  if (window.crypto && typeof window.crypto.randomUUID === 'function') {
    return window.crypto.randomUUID();
  }
  return 'c-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10);
}

function stopPresence() {
  if (!presence) return;
  const current = presence;
  presence = null;
  try { current.unsubscribe(); } catch { /* listener already gone */ }
  try { onDisconnect(current.connectionRef).cancel(); } catch { /* not connected */ }
  try { onDisconnect(current.lastSeenRef).cancel(); } catch { /* not connected */ }
  remove(current.connectionRef).catch(() => {});
}

function startPresence(user) {
  stopPresence();
  if (!user) return;
  const connectionRef = ref(db, `presence/${user.uid}/connections/${newConnectionId()}`);
  const lastSeenRef = ref(db, `presence/${user.uid}/lastSeen`);
  const connectedRef = ref(db, '.info/connected');
  const unsubscribe = onValue(connectedRef, snapshot => {
    if (snapshot.val() !== true) return;
    onDisconnect(connectionRef).remove().catch(() => {});
    onDisconnect(lastSeenRef).set(serverTimestamp()).catch(() => {});
    set(connectionRef, { online: true, lastSeen: serverTimestamp() }).catch(() => {});
    set(lastSeenRef, serverTimestamp()).catch(() => {});
  }, () => {
    // Presence is best-effort; a rules or network failure must not break the UI.
  });
  presence = { unsubscribe, connectionRef, lastSeenRef };
}

onAuthStateChanged(auth, user => {
  if (user) startPresence(user);
  else stopPresence();
});

async function signInWithGoogle() {
  const provider = new GoogleAuthProvider();
  provider.setCustomParameters({ prompt: 'select_account' });
  try {
    return await signInWithPopup(auth, provider);
  } catch (error) {
    if (error && ['auth/popup-blocked', 'auth/operation-not-supported-in-this-environment'].includes(error.code)) {
      await signInWithRedirect(auth, provider);
      return null;
    }
    throw error;
  }
}

async function signInWithEmail(email, password) {
  const credential = await signInWithEmailAndPassword(auth, email, password);
  return credential.user;
}

async function signUpWithEmail(email, password, displayName) {
  const credential = await createUserWithEmailAndPassword(auth, email, password);
  if (displayName) {
    try {
      await updateProfile(credential.user, { displayName });
    } catch {
      // The account is already created; a profile-name failure is not fatal.
    }
  }
  try {
    await sendEmailVerification(credential.user);
  } catch {
    // The account is still usable; the UI exposes a resend action.
  }
  return credential.user;
}

async function sendPasswordReset(email) {
  await sendPasswordResetEmail(auth, email);
}

async function sendVerification() {
  if (!auth.currentUser) throw new Error('No signed-in user.');
  await sendEmailVerification(auth.currentUser);
}

async function signOutUser() {
  stopPresence();
  await signOut(auth);
}

async function getIdToken(forceRefresh = false) {
  if (!auth.currentUser) return '';
  return auth.currentUser.getIdToken(forceRefresh);
}

function waitForUser() {
  return new Promise(resolve => {
    let settled = false;
    const finish = user => {
      if (settled) return;
      settled = true;
      resolve(user || null);
    };
    const unsubscribe = onAuthStateChanged(auth, user => {
      unsubscribe();
      finish(user);
    }, () => {
      unsubscribe();
      finish(null);
    });
  });
}

async function setRemember(remember) {
  const persistence = remember ? browserLocalPersistence : browserSessionPersistence;
  try { localStorage.setItem('webx.remember', remember ? '1' : '0'); } catch { /* storage may be blocked */ }
  await setPersistence(auth, persistence);
  return Boolean(remember);
}

async function getSessionInfo() {
  const user = auth.currentUser;
  if (!user) return null;
  const result = await user.getIdTokenResult();
  return {
    expirationTime: result.expirationTime,
    authTime: result.authTime,
    signInProvider: result.signInProvider,
    claims: result.claims
  };
}

function consumeRedirectError() {
  const error = redirectError;
  redirectError = null;
  return error;
}

window.WebxFirebase = {
  ready,
  redirectSettled,
  available: true,
  projectId: firebaseConfig.projectId,
  normalize,
  onAuthStateChanged: callback => onAuthStateChanged(auth, callback),
  waitForUser,
  currentUser: () => auth.currentUser,
  getIdToken,
  getSessionInfo,
  setRemember,
  signInWithGoogle,
  signInWithEmail,
  signUpWithEmail,
  sendPasswordReset,
  sendVerification,
  signOut: signOutUser,
  friendlyError,
  consumeRedirectError
};

window.dispatchEvent(new CustomEvent('webx:firebase-ready'));

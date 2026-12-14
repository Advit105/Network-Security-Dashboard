// ═══════════════════════════════════════════════════
//  gauth.js — Google sign-in (Firebase Auth) + per-user
//  blocklist sync (Firestore). ES module, no build step.
//
//  Being retired: backup.js offers a JSON export (including this cloud copy).
//  Data routing is decided in blocklist.js:
//     Google user → this module's `store` (Firestore)
//     otherwise   → localStorage (guest)
//
//  UI lives in backup.js (classic script, works even if this module fails
//  to load). This module announces auth changes with
//    document 'sentinel:auth' { detail: { user: {email,name}|null, signedOut } }
//  where signedOut is true only for a real sign-out (not the initial guest state).
//
//  Fail-safe: if firebase-config.js still holds placeholders, Google sign-in
//  is disabled and the app keeps working in guest mode.
// ═══════════════════════════════════════════════════
import { initializeApp } from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js';
import {
  getAuth, GoogleAuthProvider, signInWithPopup, signOut, onAuthStateChanged,
} from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js';
import {
  initializeAppCheck, ReCaptchaV3Provider,
} from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-app-check.js';
import {
  getFirestore, collection, addDoc, deleteDoc, doc, onSnapshot, getDoc, getDocs, setDoc,
} from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-firestore.js';

const GUEST_KEY = 'sentinelx_blocklist_guest';   // guest list, parked while signed in
const DISPLAY_KEY = 'sentinelx_blocklist';
const cfg = window.FIREBASE_CONFIG || {};
const configured = cfg.apiKey && !String(cfg.apiKey).includes('TODO');

const announce = (user, signedOut = false) => document.dispatchEvent(new CustomEvent('sentinel:auth', {
  detail: { user: user ? { email: user.email || '', name: user.displayName || '' } : null, signedOut },
}));

// ── Not configured yet: expose a stub (backup.js shows the hint) ──
if (!configured) {
  window.GAuth = { configured: false, isSignedIn: () => false };
} else {
  const app = initializeApp(cfg);

  // App Check (reCAPTCHA v3) — init before other services so their requests
  // carry the attestation token. Only when a real site key is configured.
  const siteKey = window.APPCHECK_SITE_KEY;
  if (siteKey && !String(siteKey).includes('TODO')) {
    try {
      initializeAppCheck(app, {
        provider: new ReCaptchaV3Provider(siteKey),
        isTokenAutoRefreshEnabled: true,
      });
    } catch (e) { console.warn('App Check init failed:', e); }
  }

  const auth = getAuth(app);
  const db = getFirestore(app);
  const provider = new GoogleAuthProvider();

  let currentUser = null;
  let synced = false;

  // ── Firestore store. Blocklist path: users/{uid}/blocklist ──
  const store = {
    async listBlocklist() {
      const snap = await getDocs(collection(db, 'users', currentUser.uid, 'blocklist'));
      return snap.docs.map(d => ({ id: d.id, ...d.data() }));
    },
    async addBlocklist(ip, reason, severity) {
      const created_at = new Date().toISOString();
      const ref = await addDoc(collection(db, 'users', currentUser.uid, 'blocklist'),
        { ip, reason, severity, created_at });
      return { id: ref.id, ip, reason, severity, created_at };
    },
    async removeBlocklist(id) {
      await deleteDoc(doc(db, 'users', currentUser.uid, 'blocklist', id));
    },
    // Investigation cases (users/{uid}/cases)
    async listCases() {
      const snap = await getDocs(collection(db, 'users', currentUser.uid, 'cases'));
      return snap.docs.map(d => ({ id: d.id, ...d.data() }));
    },
    async addCase(data) {
      const r = await addDoc(collection(db, 'users', currentUser.uid, 'cases'), data);
      return r.id;
    },
    async updateCase(id, patch) {
      await setDoc(doc(db, 'users', currentUser.uid, 'cases', id), patch, { merge: true });
    },
    async deleteCase(id) {
      await deleteDoc(doc(db, 'users', currentUser.uid, 'cases', id));
    },
  };

  // ── User preferences (theme, …) at users/{uid}/prefs/app ──
  async function savePref(key, value) {
    if (!currentUser) return;
    try { await setDoc(doc(db, 'users', currentUser.uid, 'prefs', 'app'), { [key]: value }, { merge: true }); }
    catch (e) { console.warn('savePref failed:', e); }
  }
  async function loadPrefs() {
    if (!currentUser) return null;
    try {
      const s = await getDoc(doc(db, 'users', currentUser.uid, 'prefs', 'app'));
      return s.exists() ? s.data() : null;
    } catch { return null; }
  }

  // ── Guest ↔ cloud snapshot ──
  // Park only once: after a signed-in reload DISPLAY_KEY holds the cloud mirror, not the guest list.
  const backupGuest = () => { if (localStorage.getItem(GUEST_KEY) === null) localStorage.setItem(GUEST_KEY, localStorage.getItem(DISPLAY_KEY) || '[]'); };
  function restoreGuest() {
    localStorage.setItem(DISPLAY_KEY, localStorage.getItem(GUEST_KEY) || '[]');
    localStorage.removeItem(GUEST_KEY);
    window.refreshBlocklistViews?.();
  }
  async function signIn() {
    try { await signInWithPopup(auth, provider); }
    catch (e) {
      console.error('Google sign-in failed:', e);
      (window.showToast || (() => {}))('Google sign-in failed: ' + (e.code || e.message), 'danger');
    }
  }
  const doSignOut = () => signOut(auth).catch(() => {});

  let unsub = null;
  onAuthStateChanged(auth, (user) => {
    currentUser = user;
    const signedOut = !user && synced;
    if (user && !synced) {
      synced = true;
      backupGuest();
      // Live: any change to users/{uid}/blocklist — this tab, another tab, or
      // another device — pushes straight into the display. No manual refresh.
      unsub = onSnapshot(collection(db, 'users', user.uid, 'blocklist'),
        (snap) => window.setBlocklistFromServer?.(snap.docs.map(d => ({ id: d.id, ...d.data() }))),
        (err) => console.warn('Firestore listen failed:', err));
      // Apply saved preferences — the user's theme follows them across devices.
      loadPrefs().then(p => { if (p?.theme && window.setTheme) window.setTheme(p.theme); });
      // Pull the user's investigation cases (uploads any guest-made ones first).
      window.hydrateCasesFromServer?.();
    } else if (!user && synced) {
      synced = false;
      if (unsub) { unsub(); unsub = null; }
      restoreGuest();
    }
    announce(user, signedOut);   // backup.js renders the widget + sign-out hygiene
  });

  window.GAuth = {
    configured: true,
    isSignedIn: () => !!currentUser,
    user: () => currentUser,
    signIn,
    signOut: doSignOut,
    store,
    savePref,
    loadPrefs,
  };
}

// SK series — Firebase → shadow account migration (client side reference, zero dependencies)
//
// Firebase authentication stays as the login option. After the user signs in with Firebase:
//   1. get a fresh Firebase ID token
//   2. POST it to the SK adapter  /v1/shadow/from-firebase
//   3. the adapter verifies it and returns the shadow ID (created on first login)
//   4. sign OUT of Firebase and continue the session as the shadow ID
//
// On later visits the login screen still shows "Firebase でログイン": the same exchange returns
// the same shadow account, so the user never sees the shadow ID or any password.

export const SHADOW_STORAGE_KEY = "sk.account.shadowId";

/**
 * @param {object} opts
 * @param {() => Promise<string>} opts.getFirebaseIdToken   e.g. () => firebaseUser.getIdToken(true)
 * @param {() => Promise<void>} opts.signOutFirebase        e.g. () => signOut(firebaseAuth)
 * @param {string} opts.adapterBaseUrl                      SK series adapter Worker URL
 * @param {(id: string) => void} [opts.onShadowSession]     called after switching to the shadow ID
 * @param {Storage} [opts.storage]                          defaults to localStorage
 */
export async function exchangeFirebaseForShadow({ getFirebaseIdToken, signOutFirebase, adapterBaseUrl, onShadowSession, storage = (typeof localStorage !== "undefined" ? localStorage : null) }) {
  const idToken = await getFirebaseIdToken();
  const res = await fetch(`${String(adapterBaseUrl).replace(/\/+$/, "")}/v1/shadow/from-firebase`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "omit",
    cache: "no-store",
    body: JSON.stringify({ idToken }),
  });
  const json = await res.json().catch(() => null);
  if (!res.ok || !json || json.ok === false) {
    const code = (json && json.error && json.error.code) || `http_${res.status}`;
    throw Object.assign(new Error(`shadow exchange failed: ${code}`), { code, status: res.status });
  }
  // Firebase is signed out; the session now uses the shadow ID.
  await signOutFirebase();
  if (storage) storage.setItem(SHADOW_STORAGE_KEY, json.shadow_id);
  if (typeof onShadowSession === "function") onShadowSession(json.shadow_id);

  // Recommended next step: with the shadow session active, register an Artichoke passkey
  // (via ArtichokeClient.registerPasskey) so the account can also be opened with a passkey
  // without Firebase. Until then, every login goes through the Firebase exchange above.
  return { shadowId: json.shadow_id, created: !!json.created };
}

/**
 * Example wiring with the Firebase Web SDK v9+ (host app supplies these imports):
 *
 *   import { getAuth, signInWithPopup, GoogleAuthProvider, signOut } from "firebase/auth";
 *   const auth = getAuth(app);
 *   await signInWithPopup(auth, new GoogleAuthProvider());
 *   await exchangeFirebaseForShadow({
 *     getFirebaseIdToken: () => auth.currentUser.getIdToken(true),
 *     signOutFirebase: () => signOut(auth),
 *     adapterBaseUrl: "https://sk-series-adapter.example.workers.dev",
 *     onShadowSession: (shadowId) => openAppSession(shadowId),
 *   });
 *
 * The password of the shadow account is a server-generated random value that is never sent
 * to the client, so "Firebase でログイン" remains the user-facing login option.
 */

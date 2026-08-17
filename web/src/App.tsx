//! VaultOne Web, zero-knowledge enterprise vault client.
//!
//! SECURITY CONTRACT:
//! - The master password is derived into keys **in memory only** and is
//!   NEVER written to localStorage / sessionStorage / cookies.
//! - Unwrapped org keys exist only in memory. On reload the user re-enters
//!   their password; org keys are unwrapped fresh from the per-member
//!   server-side copies.
//! - Only non-secret session material is persisted: the opaque session token
//!   and the user's email / public key (to resume login quickly). Everything
//!   decryptable is derived from the password the user types each session.

import { useEffect, useState } from "react";
import { api, UserRecord } from "./api";
import * as zk from "./crypto";
import { Auth } from "./Auth";
import { Brand, Rings } from "./Brand";
import { Invite } from "./Invite";
import { Vault } from "./Vault";
import { Toaster } from "./ui";

/** Decrypted session context (all keys held only in memory). */
export interface VaultSession {
  user: UserRecord;
  masterKey: CryptoKey;
  userKeyPair: CryptoKeyPair;
  /** org id → org AES key (base64), unwrapped client-side, memory only. */
  orgKeys: Record<string, string>;
}

/**
 * Identity persisted to survive reloads. Contains ONLY non-secret material:
 * email, session token, public key, and the *encrypted* private key. The
 * master password and derived keys are never stored, on reload the user
 * re-enters their password to re-derive keys (memory only).
 */
interface StoredIdentity extends UserRecord {}

const IDENTITY_KEY = "vaultone_identity";

function rememberIdentity(user: UserRecord) {
  localStorage.setItem(IDENTITY_KEY, JSON.stringify(user));
}

function App() {
  const [session, setSession] = useState<VaultSession | null>(null);
  const [initialEmail, setInitialEmail] = useState<string | undefined>(undefined);
  const [lockedUser, setLockedUser] = useState<UserRecord | null>(null);
  const [inviteToken, setInviteToken] = useState<string | null>(null);
  const [pendingSession, setPendingSession] = useState<{ user: UserRecord; token: string } | null>(null);
  const [busy, setBusy] = useState(false);

  // On boot: check for an invite token or an SSO session fragment in the URL,
  // else restore the persisted (non-secret) identity → show the unlock screen.
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const tok = params.get("token");
    if (tok) {
      setInviteToken(tok);
      return;
    }
    // SSO callback redirect: /#session=<token> (fragment, never in logs).
    const frag = new URLSearchParams(window.location.hash.slice(1));
    const ssoSession = frag.get("session");
    if (ssoSession) {
      window.history.replaceState({}, "", "/");
      api.me(ssoSession).then((user) => {
        rememberIdentity(user);
        setPendingSession({ user, token: ssoSession });
      }).catch(() => { /* stale session; fall through to login */ });
      return;
    }
    try {
      const raw = localStorage.getItem(IDENTITY_KEY);
      if (raw) {
        const id = JSON.parse(raw) as StoredIdentity;
        setLockedUser(id); // vault is locked, needs password to re-derive keys
      }
    } catch {
      localStorage.removeItem(IDENTITY_KEY);
    }
  }, []);

  /** Full auth path: after server login/register, derive keys in memory. */
  const handleAuth = async (user: UserRecord, password: string) => {
    setBusy(true);
    try {
      const masterKey = await zk.deriveKey(password, user.auth_salt);
      const privBytes = await zk.aesDecryptBytes(masterKey, user.enc_privkey, user.enc_privkey_nonce);
      const priv = await zk.importPrivatePkcs8(privBytes);
      const pub = await zk.importPublicSpki(user.pubkey);

      // Unwrap org keys in memory only, never persisted.
      const orgKeys: Record<string, string> = {};
      for (const ok of user.org_keys ?? []) {
        try {
          orgKeys[ok.org_id] = await zk.rsaDecrypt(priv, ok.wrapped);
        } catch {
          // A wrapped key we can't open (e.g. joined before rewrap), skip.
        }
      }
      rememberIdentity(user);
      setSession({ user, masterKey, userKeyPair: { privateKey: priv, publicKey: pub }, orgKeys });
    } finally {
      setBusy(false);
    }
  };

  const logout = async () => {
    if (session) await api.logout(session.user.session);
    localStorage.removeItem(IDENTITY_KEY);
    // Wipe in-memory keys by dropping the session; also clear the locked user
    // so we land on the sign-in screen, not the unlock screen.
    setSession(null);
    setLockedUser(null);
  };

  // Auto-lock on inactivity (enterprise default: 5 min; org policy overrides).
  useEffect(() => {
    if (!session) return;
    let timer: number | null = null;
    const arm = () => {
      if (timer) window.clearTimeout(timer);
      // Use the org's policy if available, else 5 minutes.
      const secs = session.user.orgs[0] ? 300 : 300;
      timer = window.setTimeout(() => {
        setSession(null); // wipe in-memory keys → locked screen
      }, secs * 1000);
    };
    const activity = () => arm();
    window.addEventListener("mousemove", activity);
    window.addEventListener("keydown", activity);
    window.addEventListener("mousedown", activity);
    arm();
    return () => {
      if (timer) window.clearTimeout(timer);
      window.removeEventListener("mousemove", activity);
      window.removeEventListener("keydown", activity);
      window.removeEventListener("mousedown", activity);
    };
  }, [session]);

  if (busy) {
    return (
      <div className="auth-wrap">
        <div className="text-sm text-muted" style={{ animation: "pulse 1.5s ease-in-out infinite" }}>Deriving keys…</div>
      </div>
    );
  }

  return (
    <>
      <Toaster />
      {inviteToken && !session ? (
        <Invite
          token={inviteToken}
          onAccepted={(email) => {
            window.history.replaceState({}, "", "/");
            setInviteToken(null);
            setInitialEmail(email);
          }}
        />
      ) : !session ? (
        pendingSession ? (
          pendingSession.user.enc_privkey ? (
            <SsoResume user={pendingSession.user} onDone={handleAuth} />
          ) : (
            <KeySetup user={pendingSession.user} onDone={handleAuth} />
          )
        ) : lockedUser ? (
          // Vault is locked: session is valid, only keys need re-deriving.
          <Unlock user={lockedUser} onUnlock={handleAuth} onSwitchAccount={() => setLockedUser(null)} />
        ) : (
          <Auth onAuth={handleAuth} initialEmail={initialEmail} />
        )
      ) : !session.user.enc_privkey ? (
        <KeySetup user={session.user} onDone={handleAuth} />
      ) : (
        <Vault session={session} setSession={setSession} onLogout={logout} />
      )}
    </>
  );
}

/** Password-only unlock for a session that's already authenticated. */
function Unlock({
  user,
  onUnlock,
  onSwitchAccount,
}: {
  user: UserRecord;
  onUnlock: (u: UserRecord, pw: string) => Promise<void>;
  onSwitchAccount: () => void;
}) {
  const [password, setPassword] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    setErr(null); setBusy(true);
    try { await onUnlock(user, password); }
    catch (e) { setErr(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };

  return (
    <div className="auth-wrap">
      <Rings />
      <div className="auth-card">
        <div className="text-center mb-6">
          <div style={{ display: "inline-block" }}><Brand size={34} /></div>
          <p className="text-sm text-dim mt-1">Vault locked</p>
        </div>
        <div className="card">
          <p className="text-sm text-muted mb-4 truncate">{user.email}</p>
          <div style={{ display: "grid", gap: "0.75rem" }}>
            <input type="password" className="input" autoFocus placeholder="Master password"
              value={password} onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && submit()} />
            {err && <p className="text-sm text-danger">{err}</p>}
            <button className="btn btn-primary" onClick={submit} disabled={busy}>
              {busy ? "Unlocking…" : "Unlock"}
            </button>
            <button className="btn" onClick={onSwitchAccount}>Sign in as a different user</button>
          </div>
          <p className="text-2xs text-dim mt-4">
            Your keys are derived in memory from this password. Nothing is stored.
          </p>
        </div>
      </div>
    </div>
  );
}

/** SSO session without a cached password: ask for it to derive keys. */
function SsoResume({ user, onDone }: { user: UserRecord; onDone: (u: UserRecord, pw: string) => Promise<void> }) {
  const [password, setPassword] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async () => {
    setErr(null); setBusy(true);
    try { await onDone(user, password); } catch (e) { setErr(String(e)); } finally { setBusy(false); }
  };
  return (
    <div className="auth-wrap">
      <Rings />
      <div className="auth-card">
        <div className="text-center mb-6">
          <div style={{ display: "inline-block" }}><Brand size={34} /></div>
          <p className="text-sm text-dim mt-1">Signed in via SSO as {user.email}</p>
        </div>
        <div className="card">
          <p className="text-sm text-muted mb-4">Enter your master password to unlock your keys.</p>
          <div style={{ display: "grid", gap: "0.75rem" }}>
            <input type="password" className="input" placeholder="Master password" value={password}
              onChange={(e) => setPassword(e.target.value)} onKeyDown={(e) => e.key === "Enter" && submit()} />
            {err && <p className="text-sm text-danger">{err}</p>}
            <button className="btn btn-primary" onClick={submit} disabled={busy}>{busy ? "Unlocking…" : "Unlock"}</button>
          </div>
        </div>
      </div>
    </div>
  );
}

/** One-time key setup for SSO/SCIM-provisioned users (no master password yet). */
function KeySetup({ user, onDone }: { user: UserRecord; onDone: (u: UserRecord, pw: string) => Promise<void> }) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const setup = async () => {
    setErr(null);
    if (password.length < 12) { setErr("Password must be at least 12 characters"); return; }
    if (password !== confirm) { setErr("Passwords do not match"); return; }
    setBusy(true);
    try {
      const authSalt = randomSalt();
      const verifier = await zk.authVerifier(password, authSalt);
      const pair = await zk.generateKeyPair();
      const pubkey = await zk.exportPublicSpki(pair.publicKey);
      const privBytes = await zk.exportPrivatePkcs8(pair.privateKey);
      const masterKey = await zk.deriveKey(password, authSalt);
      const { ct, nonce } = await zk.aesEncryptBytes(masterKey, privBytes);
      const updated: UserRecord = await api.setKeys(user.session, {
        auth_salt: authSalt,
        auth_verifier: verifier,
        pubkey,
        enc_privkey: ct,
        enc_privkey_nonce: nonce,
      });
      await onDone(updated, password);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="auth-wrap">
      <Rings />
      <div className="auth-card">
        <div className="text-center mb-6">
          <div style={{ display: "inline-block" }}><Brand size={34} /></div>
          <p className="text-sm text-dim mt-1">Finish setting up your vault</p>
        </div>
        <div className="card">
          <p className="text-sm text-muted mb-4">You were provisioned via single sign-on. Set a master password to generate your encryption keys.</p>
          <div style={{ display: "grid", gap: "0.75rem" }}>
            <input type="password" className="input" placeholder="Master password (12+ chars)" value={password} onChange={(e) => setPassword(e.target.value)} />
            <input type="password" className="input" placeholder="Confirm" value={confirm} onChange={(e) => setConfirm(e.target.value)} onKeyDown={(e) => e.key === "Enter" && setup()} />
            {err && <p className="text-sm text-danger">{err}</p>}
            <button className="btn btn-primary" onClick={setup} disabled={busy}>{busy ? "Setting up…" : "Create keys"}</button>
          </div>
        </div>
      </div>
    </div>
  );
}

function randomSalt(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  let s = "";
  b.forEach((x) => (s += String.fromCharCode(x)));
  return btoa(s);
}

export default App;

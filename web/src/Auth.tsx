//! Register / Login with zero-knowledge crypto.
//!
//! On register the client:
//!   1. generates a random auth salt,
//!   2. derives the master key + auth verifier from the password (PBKDF2),
//!   3. generates an RSA-OAEP-4096 keypair,
//!   4. encrypts the private key with the master key,
//!   5. sends the verifier + public key + encrypted private key.
//! The raw password and master key never leave the browser.

import { useState } from "react";
import { api, UserRecord } from "./api";
import * as zk from "./crypto";
import { Brand, Rings } from "./Brand";

export function Auth({
  onAuth,
  initialEmail,
}: {
  onAuth: (u: UserRecord, password: string) => Promise<void>;
  initialEmail?: string;
}) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState(initialEmail ?? "");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    setErr(null);
    setBusy(true);
    try {
      if (mode === "login") {
        const user = await api.login({ email, password });
        await onAuth(user, password);
      } else {
        if (password.length < 12) throw new Error("Password must be at least 12 characters");
        // Zero-knowledge registration.
        const authSalt = randomSalt();
        const verifier = await zk.authVerifier(password, authSalt);
        const pair = await zk.generateKeyPair();
        const pubkey = await zk.exportPublicSpki(pair.publicKey);
        const privBytes = await zk.exportPrivatePkcs8(pair.privateKey);
        const masterKey = await zk.deriveKey(password, authSalt);
        const { ct, nonce } = await zk.aesEncryptBytes(masterKey, privBytes);
        const user = await api.register({
          email,
          password: "", // server never sees it; verifier is the credential
          display_name: displayName,
          auth_salt: authSalt,
          auth_verifier: verifier,
          pubkey,
          enc_privkey: ct,
          enc_privkey_nonce: nonce,
        });
        await onAuth(user, password);
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const sso = async () => {
    setErr(null);
    setBusy(true);
    try {
      const res = await fetch("/oauth/authorize?state=vaultone-web", { redirect: "manual" });
      if (res.type === "opaqueredirect") {
        // SSO configured: the browser will follow the 302 to the IdP.
        window.location.href = "/oauth/authorize?state=vaultone-web";
        return;
      }
      if (res.status === 503) {
        setErr("SSO is not configured on this server. Set VAULT_OIDC_* and restart.");
        return;
      }
      if (!res.ok) {
        const body = await res.json().catch(() => ({ error: res.statusText }));
        throw new Error(body.error || `HTTP ${res.status}`);
      }
      window.location.href = res.url;
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="auth-wrap">
      <Rings />
      <div className="auth-card" style={{ position: "relative" }}>
        <div className="text-center mb-6">
          <div style={{ display: "inline-block" }}><Brand size={34} /></div>
          <p className="text-sm text-dim mt-1">Zero-knowledge enterprise vault</p>
        </div>

        <div className="card">
          <div className="tab-toggle">
            {(["login", "register"] as const).map((m) => (
              <button key={m} className={`tab-btn ${mode === m ? "active" : ""}`} onClick={() => setMode(m)}>
                {m === "login" ? "Sign in" : "Register"}
              </button>
            ))}
          </div>

          <div style={{ display: "grid", gap: "0.75rem" }}>
            {mode === "register" && (
              <input
                className="input"
                placeholder="Display name"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
              />
            )}
            <input
              className="input"
              placeholder="you@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
            <input
              type="password"
              className="input"
              placeholder="Master password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && submit()}
            />
            {mode === "register" && (
              <p className="text-2xs text-dim">
                Encrypted with PBKDF2 + AES-256-GCM in your browser. The server stores only a strong
                verifier and ciphertext. Your keys never leave memory.
              </p>
            )}
            {err && <p className="text-sm text-danger">{err}</p>}
            <button className="btn btn-primary" onClick={submit} disabled={busy}>
              {busy ? "Working…" : mode === "login" ? "Unlock" : "Create account"}
            </button>
            <div className="flex items-center gap-3">
              <div style={{ flex: 1, height: 1, background: "var(--line)" }} />
              <span className="text-2xs text-dim">or</span>
              <div style={{ flex: 1, height: 1, background: "var(--line)" }} />
            </div>
            <button className="btn" onClick={sso}>
              SSO · OIDC (Entra / Okta / Keycloak)
            </button>
          </div>
        </div>

        <p className="text-2xs text-dim text-center mt-6">
          Self-hosted · strict CSP · rate-limited · audit-logged
        </p>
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

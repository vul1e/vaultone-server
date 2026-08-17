//! Invite acceptance page: an admin invited this email; the invitee sets up
//! their master password + RSA keypair here (zero-knowledge) and joins the org.

import { useEffect, useState } from "react";
import { api } from "./api";
import * as zk from "./crypto";
import { Brand, Rings } from "./Brand";

export function Invite({
  token,
  onAccepted,
}: {
  token: string;
  onAccepted: (email: string) => void;
}) {
  const [info, setInfo] = useState<{ email: string; org_name: string; role: string } | null>(null);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.getInvite(token).then(setInfo).catch((e) => setErr(String(e)));
  }, [token]);

  const accept = async () => {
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
      await api.acceptInvite(token, {
        email: info?.email ?? "",
        password: "",
        auth_salt: authSalt,
        auth_verifier: verifier,
        pubkey,
        enc_privkey: ct,
        enc_privkey_nonce: nonce,
      });
      onAccepted(info?.email ?? "");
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
          <p className="text-sm text-dim mt-1">You've been invited</p>
        </div>

        <div className="card">
          {err && !info && <p className="text-sm text-danger mb-4">{err}</p>}
          {info && (
            <>
              <div className="card mb-4" style={{ background: "#0e0e0e" }}>
                <div className="text-xs text-dim">Invited as</div>
                <div className="truncate">{info.email}</div>
                <div className="text-xs text-dim mt-2">Organization</div>
                <div className="truncate">{info.org_name}</div>
                <div className="text-xs text-dim mt-2">Role</div>
                <div>{info.role}</div>
              </div>

              <div style={{ display: "grid", gap: "0.75rem" }}>
                <input type="password" className="input" placeholder="Create a master password (12+ chars)"
                  value={password} onChange={(e) => setPassword(e.target.value)} />
                <input type="password" className="input" placeholder="Confirm master password"
                  value={confirm} onChange={(e) => setConfirm(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && accept()} />
                <p className="text-2xs text-dim">
                  Your keypair is generated and encrypted entirely in your browser. The server never sees
                  your password or keys.
                </p>
                {err && <p className="text-sm text-danger">{err}</p>}
                <button className="btn btn-primary" onClick={accept} disabled={busy}>
                  {busy ? "Setting up…" : "Accept invitation & join"}
                </button>
              </div>
            </>
          )}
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

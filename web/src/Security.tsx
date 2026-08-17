//! Enterprise security & privacy panel: devices/sessions, org password
//! policy, account self-service (password change, GDPR export, erasure),
//! and a filterable audit log with JSONL export.

import { useEffect, useState } from "react";
import {
  Monitor, Smartphone, Globe, Trash2, Download, ShieldAlert, KeyRound,
  Lock, FileDown, UserX, Check,
} from "lucide-react";
import { api, OrgSettings, SessionDto } from "./api";
import { VaultSession } from "./App";
import { Btn, ConfirmModal, toast } from "./ui";

type Tab = "devices" | "policy" | "account" | "audit";

export function SecurityPanel({ session, onLock }: { session: VaultSession; onLock: () => void }) {
  const [tab, setTab] = useState<Tab>("devices");
  const [sessions, setSessions] = useState<SessionDto[]>([]);
  const [settings, setSettings] = useState<OrgSettings | null>(null);
  const [audit, setAudit] = useState<{ ts: string; actor: string; action: string; detail: string }[]>([]);
  const [auditFilter, setAuditFilter] = useState("");
  const [confirmAll, setConfirmAll] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const orgId = session.user.orgs[0]?.id ?? null;

  const loadSessions = async () => setSessions(await api.sessions(session.user.session));
  const loadSettings = async () => { if (orgId) setSettings(await api.orgSettings(session.user.session, orgId)); };
  const loadAudit = async () => setAudit(await api.audit(session.user.session));

  useEffect(() => { if (tab === "devices") loadSessions(); }, [tab]);
  useEffect(() => { if (tab === "policy" && !settings) loadSettings(); }, [tab]);
  useEffect(() => { if (tab === "audit") loadAudit(); }, [tab]);

  const revoke = async (token: string) => {
    await api.revokeSession(session.user.session, token);
    toast("Session revoked");
    loadSessions();
  };

  const deviceIcon = (ua: string) => /iPhone|Android|Mobile/i.test(ua) ? <Smartphone size={15} /> : /bot|curl|wget/i.test(ua) ? <Globe size={15} /> : <Monitor size={15} />;

  const tabs: [Tab, string, React.ReactNode][] = [
    ["devices", "Devices & sessions", <Monitor size={14} />],
    ["policy", "Password policy", <ShieldAlert size={14} />],
    ["account", "Account", <KeyRound size={14} />],
    ["audit", "Audit log", <FileDown size={14} />],
  ];

  return (
    <div className="content" style={{ maxWidth: "44rem" }}>
      <div className="eyebrow mb-2" style={{ fontSize: "0.8rem" }}>Security & privacy</div>
      <div className="view-tabs mb-6">
        {tabs.map(([id, label, icon]) => (
          <button key={id} className={`view-tab ${tab === id ? "active" : ""}`} onClick={() => setTab(id)}>
            <span className="flex items-center gap-1.5">{icon} {label}</span>
          </button>
        ))}
      </div>

      {tab === "devices" && (
        <div>
          <div className="flex items-center justify-between mb-3">
            <span className="text-sm text-muted">{sessions.length} active session{sessions.length === 1 ? "" : "s"}</span>
            <Btn size="sm" variant="danger" onClick={() => setConfirmAll(true)}>Sign out all other devices</Btn>
          </div>
          <div className="card list-card">
            {sessions.map((s) => (
              <div key={s.token} className="row">
                <span style={{ color: "var(--dim)" }}>{deviceIcon(s.user_agent)}</span>
                <div className="flex-1 min-w-0">
                  <div className="text-sm truncate">
                    {s.current ? <span className="flex items-center gap-1.5"><Check size={14} className="text-ok" /> This device</span> : s.user_agent || "Unknown device"}
                  </div>
                  <div className="text-2xs text-dim mono">
                    {s.ip === "unknown" ? "" : `${s.ip} · `}{new Date(s.last_seen * 1000).toLocaleString()}
                  </div>
                </div>
                {!s.current && (
                  <button className="icon-btn danger" title="Revoke" onClick={() => revoke(s.token)}><Trash2 size={15} /></button>
                )}
              </div>
            ))}
            {sessions.length === 0 && <div className="row text-dim text-sm">No active sessions.</div>}
          </div>
          <p className="text-2xs text-dim mt-3">
            Sessions are opaque tokens. Revoking one signs that device out immediately, the device can't re-enter without your master password.
          </p>
        </div>
      )}

      {tab === "policy" && settings && (
        <PolicyEditor session={session} orgId={orgId!} settings={settings} onSaved={(s) => setSettings(s)} />
      )}
      {tab === "policy" && !settings && <p className="text-dim text-sm">Create an organization to configure policy.</p>}

      {tab === "account" && (
        <AccountSettings session={session} onLock={onLock} onDelete={() => setConfirmDelete(true)} />
      )}

      {tab === "audit" && (
        <div>
          <div className="flex items-center gap-2 mb-3">
            <input className="input" placeholder="Filter by action or detail…" value={auditFilter}
              onChange={(e) => setAuditFilter(e.target.value)} style={{ maxWidth: 320 }} />
            <Btn size="sm" onClick={async () => {
              const text = await api.exportAudit(session.user.session);
              const blob = new Blob([text], { type: "application/x-ndjson" });
              const url = URL.createObjectURL(blob);
              const a = document.createElement("a"); a.href = url; a.download = "vaultone-audit.jsonl"; a.click();
              URL.revokeObjectURL(url);
              toast("Audit log exported (JSONL)");
            }}><Download size={14} /> Export JSONL</Btn>
          </div>
          <div className="card list-card">
            {audit.filter((a) => !auditFilter || a.action.includes(auditFilter) || a.detail.includes(auditFilter)).slice(0, 60).map((a, i) => (
              <div key={i} className="row mono text-xs">
                <span className="text-dim w-40 shrink-0">{a.ts.slice(0, 19).replace("T", " ")}</span>
                <span className="text-muted w-28 shrink-0">{a.action}</span>
                <span className="text-muted truncate">{a.detail}</span>
              </div>
            ))}
            {audit.length === 0 && <div className="row text-dim text-sm">No audit events yet.</div>}
          </div>
        </div>
      )}

      {confirmAll && (
        <ConfirmModal title="Sign out all other devices" message="This revokes every session except this one. Other devices will need your master password to reconnect."
          confirmLabel="Sign out all" onConfirm={async () => { await api.revokeAllSessions(session.user.session); toast("All other sessions revoked"); loadSessions(); }} onClose={() => setConfirmAll(false)} />
      )}
      {confirmDelete && (
        <ConfirmModal title="Delete your account" message="This permanently erases your account, sessions, and org memberships. This is irreversible and cannot be undone."
          confirmLabel="Erase account" onConfirm={async () => {
            await api.deleteAccount(session.user.session);
            localStorage.removeItem("vaultone_identity");
            window.location.href = "/";
          }} onClose={() => setConfirmDelete(false)} />
      )}
    </div>
  );
}

/* ---------- Password policy editor ---------- */
function PolicyEditor({ session, orgId, settings, onSaved }: {
  session: VaultSession; orgId: string; settings: OrgSettings;
  onSaved: (s: OrgSettings) => void;
}) {
  const [s, setS] = useState<OrgSettings>({ ...settings, password_policy: { ...settings.password_policy } });

  const save = async () => {
    await api.putOrgSettings(session.user.session, orgId, s);
    onSaved(s);
    toast("Password policy saved");
  };

  const P = s.password_policy;
  const setP = (patch: Partial<typeof P>) => setS({ ...s, password_policy: { ...P, ...patch } });

  return (
    <div className="space-y-4">
      <div className="card">
        <div className="eyebrow mb-3">Password policy (enforced for all members)</div>
        <div className="flex items-center gap-2 mb-3">
          <span className="text-sm text-muted w-40">Minimum length</span>
          <input type="number" min={8} max={64} value={P.min_length}
            onChange={(e) => setP({ min_length: Number(e.target.value) })}
            className="input" style={{ width: 90 }} />
        </div>
        {([
          ["Require uppercase", "require_upper"], ["Require lowercase", "require_lower"],
          ["Require a number", "require_digit"], ["Require a symbol", "require_symbol"],
        ] as const).map(([label, key]) => (
          <label key={key} className="flex items-center gap-3 cursor-pointer mb-2">
            <input type="checkbox" checked={P[key]} onChange={(e) => setP({ [key]: e.target.checked }) as never} className="accent-white" />
            <span className="text-sm text-muted">{label}</span>
          </label>
        ))}
      </div>

      <div className="card">
        <div className="eyebrow mb-3">Session & privacy</div>
        <div className="flex items-center gap-2 mb-3">
          <span className="text-sm text-muted w-40">Auto-lock (seconds)</span>
          <input type="number" min={0} max={3600} value={s.auto_lock_seconds}
            onChange={(e) => setS({ ...s, auto_lock_seconds: Number(e.target.value) })}
            className="input" style={{ width: 110 }} />
          <span className="text-2xs text-dim">0 = never</span>
        </div>
        <label className="flex items-center gap-3 cursor-pointer mb-2">
          <input type="checkbox" checked={s.require_2fa} onChange={(e) => setS({ ...s, require_2fa: e.target.checked })} className="accent-white" />
          <span className="text-sm text-muted">Require 2FA for all members</span>
        </label>
        <label className="flex items-center gap-3 cursor-pointer mb-2">
          <input type="checkbox" checked={s.block_breached} onChange={(e) => setS({ ...s, block_breached: e.target.checked })} className="accent-white" />
          <span className="text-sm text-muted">Block known-breached passwords (client-side HIBP check)</span>
        </label>
      </div>

      <Btn variant="primary" onClick={save}>Save policy</Btn>
    </div>
  );
}

/* ---------- Account self-service ---------- */
function AccountSettings({ session, onLock, onDelete }: {
  session: VaultSession; onLock: () => void; onDelete: () => void;
}) {
  const [pwOpen, setPwOpen] = useState(false);
  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [exportData, setExportData] = useState<Record<string, unknown> | null>(null);

  const changePw = async () => {
    setErr(null);
    if (newPw.length < 12) { setErr("New password must be at least 12 characters"); return; }
    if (newPw !== confirmPw) { setErr("Passwords do not match"); return; }
    setBusy(true);
    try {
      // Keep the SAME keypair: derive the current private key, then
      // re-encrypt it under the new master key. Public key stays the same
      // so org keys keep unwrapping.
      const authSalt = randomSalt();
      const verifier = await zkAuthVerifier(newPw, authSalt);
      const oldMaster = await zkDeriveKey(currentPw, session.user.auth_salt);
      const privBytes = new Uint8Array(await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: u8(session.user.enc_privkey_nonce).buffer as ArrayBuffer },
        oldMaster, u8(session.user.enc_privkey).buffer as ArrayBuffer));
      const newMaster = await zkDeriveKey(newPw, authSalt);
      const nonce = crypto.getRandomValues(new Uint8Array(12));
      const encPriv = new Uint8Array(await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce }, newMaster, privBytes.buffer as ArrayBuffer));
      await api.changePassword(session.user.session, {
        current_password: currentPw,
        new_auth_salt: authSalt,
        new_auth_verifier: verifier,
        new_enc_privkey: b64enc(encPriv),
        new_enc_privkey_nonce: b64enc(nonce),
      });
      toast("Master password changed, other devices signed out");
      setPwOpen(false); setCurrentPw(""); setNewPw(""); setConfirmPw("");
      onLock();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally { setBusy(false); }
  };

  return (
    <div className="space-y-4">
      <div className="card">
        <div className="eyebrow mb-3">Master password</div>
        <p className="text-sm text-muted mb-3">Changing your password re-wraps your keys. All other sessions are signed out for security.</p>
        {!pwOpen ? (
          <Btn onClick={() => setPwOpen(true)}><Lock size={14} /> Change master password</Btn>
        ) : (
          <div className="space-y-3">
            <input type="password" className="input" placeholder="Current master password" value={currentPw} onChange={(e) => setCurrentPw(e.target.value)} />
            <input type="password" className="input" placeholder="New master password (12+)"
              value={newPw} onChange={(e) => setNewPw(e.target.value)} />
            <input type="password" className="input" placeholder="Confirm new password" value={confirmPw} onChange={(e) => setConfirmPw(e.target.value)} />
            {err && <p className="text-sm text-danger">{err}</p>}
            <div className="flex gap-2">
              <Btn variant="primary" onClick={changePw} disabled={busy}>{busy ? "Re-encrypting…" : "Change password"}</Btn>
              <Btn onClick={() => setPwOpen(false)}>Cancel</Btn>
            </div>
          </div>
        )}
      </div>

      <div className="card">
        <div className="eyebrow mb-3">Data & privacy</div>
        <div className="flex flex-col gap-2">
          <Btn onClick={async () => {
            const data = await api.exportAccount(session.user.session);
            setExportData(data);
          }}><Download size={14} /> Export account data (GDPR)</Btn>
          <Btn variant="danger" onClick={onDelete}><UserX size={14} /> Delete account (erase data)</Btn>
        </div>
        {exportData && (
          <div className="card mt-3" style={{ background: "#0e0e0e", padding: "0.75rem" }}>
            <div className="text-2xs text-dim mb-1">Your non-secret account data:</div>
            <pre className="mono text-xs" style={{ whiteSpace: "pre-wrap", maxHeight: 200, overflowY: "auto" }}>
              {JSON.stringify(exportData, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}

function randomSalt(): string {
  const b = new Uint8Array(16); crypto.getRandomValues(b); return b64enc(b);
}
function b64enc(b: ArrayBuffer | Uint8Array): string {
  const u = new Uint8Array(b); let s = ""; u.forEach((x) => (s += String.fromCharCode(x))); return btoa(s);
}
function u8(s: string): Uint8Array {
  const bin = atob(s); const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}
async function zkAuthVerifier(password: string, saltB64: string): Promise<string> {
  const salt = u8(saltB64).buffer as ArrayBuffer;
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 600000, hash: "SHA-256" }, base, 256);
  return b64enc(bits);
}
async function zkDeriveKey(password: string, saltB64: string): Promise<CryptoKey> {
  const salt = u8(saltB64).buffer as ArrayBuffer;
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: 600000, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

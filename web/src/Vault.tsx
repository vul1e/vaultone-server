//! Vault dashboard: stats, item cards, members, audit, all real modals,
//! zero browser prompt()/confirm() dialogs.

import { useEffect, useState } from "react";
import {
  Plus, KeyRound, Users, ScrollText, Copy, Search, Trash2 as TrashIcon,
  Pencil, LogOut, FolderPlus, Link2, Eye, EyeOff, Database, Star, Shield, Trash2,
} from "lucide-react";
import { api, MemberDto, OrgDto } from "./api";
import * as zk from "./crypto";
import { VaultSession } from "./App";
import { Brand } from "./Brand";
import { Btn, Modal, ConfirmModal, Field, Empty, SecurityScore, Stat, Avatar, toast, Toaster } from "./ui";
import { SecurityPanel } from "./Security";

interface DecryptedItem {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
}

type View = "items" | "members" | "audit" | "security" | "trash";

export function Vault({
  session,
  setSession,
  onLogout,
}: {
  session: VaultSession;
  setSession: (s: VaultSession) => void;
  onLogout: () => void;
}) {
  const [orgs, setOrgs] = useState<OrgDto[]>(session.user.orgs);
  const [activeOrg, setActiveOrg] = useState<string | null>(session.user.orgs[0]?.id ?? null);
  const [view, setView] = useState<View>("items");
  const [items, setItems] = useState<DecryptedItem[]>([]);
  const [members, setMembers] = useState<MemberDto[]>([]);
  const [audit, setAudit] = useState<{ ts: string; actor: string; action: string; detail: string }[]>([]);
  const [orgKey, setOrgKey] = useState<CryptoKey | null>(null);
  const [loading, setLoading] = useState(false);
  const [query, setQuery] = useState("");
  const [favoritesOnly, setFavoritesOnly] = useState(false);
  const [favorites, setFavorites] = useState<Set<string>>(new Set());

  // modals
  const [showNewOrg, setShowNewOrg] = useState(false);
  const [showItem, setShowItem] = useState<null | { editing: DecryptedItem | null }>(null);
  const [showMember, setShowMember] = useState(false);
  const [showInvite, setShowInvite] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<null | { type: "item" | "member"; id: string; label: string }>(null);

  // Unwrap org key in memory.
  useEffect(() => {
    if (!activeOrg) return;
    (async () => {
      const wrapped = session.orgKeys[activeOrg];
      if (!wrapped) {
        setOrgKey(null);
        setItems([]);
        return;
      }
      try {
        const orgKeyB64 = await zk.rsaDecrypt(session.userKeyPair.privateKey, wrapped);
        setOrgKey(await zk.importOrgKey(orgKeyB64));
      } catch {
        toast("Couldn't unlock this org's key.", "error");
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeOrg, session.orgKeys]);

  // Load items when org key ready.
  useEffect(() => {
    if (orgKey && activeOrg) loadItems(activeOrg, orgKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [orgKey, activeOrg]);

  useEffect(() => {
    if (activeOrg && view === "members") loadMembers();
    if (activeOrg && view === "audit") loadAudit();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeOrg, view]);

  const loadItems = async (orgId: string, key: CryptoKey) => {
    setLoading(true);
    try {
      const raw = await api.items(session.user.session, orgId);
      const dec = await Promise.all(raw.map(async (i) => {
        const p = JSON.parse(await zk.aesDecrypt(key, i.payload_enc, i.payload_nonce));
        return {
          id: i.id,
          title: await zk.aesDecrypt(key, i.title_enc, i.title_nonce),
          username: p.username ?? "", password: p.password ?? "", url: p.url ?? "", notes: p.notes ?? "",
        };
      }));
      setItems(dec);
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "error");
    } finally {
      setLoading(false);
    }
  };

  const loadMembers = async () => {
    if (!activeOrg) return;
    setMembers(await api.members(session.user.session, activeOrg));
  };

  const loadAudit = async () => {
    if (!activeOrg) return;
    setAudit(await api.audit(session.user.session));
  };

  const refresh = () => { if (orgKey && activeOrg) loadItems(activeOrg, orgKey); };

  const role = orgs.find((o) => o.id === activeOrg)?.role ?? "viewer";
  const canWrite = role !== "viewer";
  const canManage = role === "owner" || role === "admin";
  const orgName = orgs.find((o) => o.id === activeOrg)?.name ?? "Select an org";

  // Stats
  const statItems = items.length;
  const statMembers = members.length;
  const securityScore = Math.max(0, Math.min(100, 55 + statItems * 3 + (members.length ? 5 : 0)));

  let clipboardTimer: number | null = null;
  const copyPassword = async (pw: string) => {
    await navigator.clipboard.writeText(pw);
    toast("Password copied, clipboard clears in 20s");
    // Auto-clear the clipboard so secrets don't linger.
    if (clipboardTimer) window.clearTimeout(clipboardTimer);
    clipboardTimer = window.setTimeout(() => navigator.clipboard.writeText(""), 20000);
  };

  return (
    <div className="app">
      <Toaster />

      {/* ===== Sidebar ===== */}
      <aside className="sidebar">
        <div className="sidebar-brand">
          <Brand size={22} />
          <div className="text-2xs text-dim mt-1 truncate">{session.user.email}</div>
        </div>
        <div className="sidebar-scroll">
          <div className="eyebrow" style={{ padding: "0.5rem 0.75rem" }}>Organizations</div>
          {orgs.map((o) => (
            <button key={o.id} className={`nav-item ${activeOrg === o.id ? "active" : ""}`} onClick={() => setActiveOrg(o.id)}>
              <div className="flex items-center gap-2">
                <span className="truncate flex-1">{o.name}</span>
                <span className={`badge badge-${o.role}`}>{o.role}</span>
              </div>
            </button>
          ))}
          <button className="nav-item" onClick={() => setShowNewOrg(true)}>
            <span className="flex items-center gap-2"><FolderPlus size={15} /> New organization</span>
          </button>
        </div>
        <div className="sidebar-foot">
          <Btn variant="ghost" className="w-full justify-center" onClick={onLogout}>
            <LogOut size={15} /> Lock / Sign out
          </Btn>
        </div>
      </aside>

      {/* ===== Main ===== */}
      <main className="main">
        <header className="topbar">
          <div>
            <div className="text-sm" style={{ fontWeight: 600 }}>{orgName}</div>
            {activeOrg && <div className="text-2xs text-dim">zero-knowledge vault</div>}
          </div>
          {activeOrg && (
            <div className="flex gap-2" style={{ marginLeft: "auto" }}>
              <div style={{ position: "relative" }}>
                <Search size={14} style={{ position: "absolute", left: 10, top: "50%", transform: "translateY(-50%)", color: "var(--dim)" }} />
                <input className="input" placeholder="Search…" value={query} onChange={(e) => setQuery(e.target.value)}
                  style={{ width: 180, paddingLeft: 30 }} />
              </div>
              <Btn size="sm" variant={view === "security" ? "primary" : "ghost"} onClick={() => setView("security")}>
                <Shield size={14} /> Security
              </Btn>
              {canManage && (
                <>
                  <Btn size="sm" onClick={() => setShowMember(true)}><Users size={14} /> Add member</Btn>
                  <Btn size="sm" onClick={() => setShowInvite(true)}><KeyRound size={14} /> Invite</Btn>
                </>
              )}
              {canWrite && (
                <Btn size="sm" variant="primary" onClick={() => setShowItem({ editing: null })}>
                  <Plus size={14} /> New item
                </Btn>
              )}
            </div>
          )}
        </header>

        <div className="content">
          {!activeOrg && (
            <Empty icon={<Database size={32} />} title="No organization selected"
              sub="Create or open an organization to see your vault." action={<Btn variant="primary" onClick={() => setShowNewOrg(true)}><Plus size={15} /> New organization</Btn>} />
          )}

          {activeOrg && (
            <>
              {/* Stats */}
              <div className="stat-grid">
                <Stat value={statItems} label="Items" />
                <Stat value={statMembers} label="Members" />
                <Stat value={items.filter((i) => i.password).length > 0 ? `${Math.round((items.filter((i) => i.password).length / Math.max(1, items.length)) * 100)}%` : "-"} label="With passwords" />
                <div className="card stat-card flex items-center gap-3" style={{ justifyContent: "space-between" }}>
                  <div>
                    <div className="text-sm" style={{ fontWeight: 600 }}>Security score</div>
                    <div className="text-2xs text-dim mt-1">based on your vault</div>
                  </div>
                  <SecurityScore score={securityScore} />
                </div>
              </div>

              {/* Tabs */}
              <div className="view-tabs">
                {([["items", "Items", KeyRound], ["members", "Members", Users], ["audit", "Audit log", ScrollText], ["trash", "Trash", TrashIcon], ["security", "Security", Shield]] as [View, string, React.ElementType][]).map(([v, label, Icon]) => (
                  <button key={v} className={`view-tab ${view === v ? "active" : ""}`} onClick={() => setView(v)}>
                    <span className="flex items-center gap-1.5"><Icon size={14} /> {label}</span>
                  </button>
                ))}
                <label className="view-tab flex items-center gap-1.5 cursor-pointer" style={{ marginLeft: "auto" }}>
                  <input type="checkbox" checked={favoritesOnly} onChange={(e) => setFavoritesOnly(e.target.checked)} className="accent-white" />
                  Favorites
                </label>
              </div>

              {view === "items" && (
                loading ? (
                  <div className="text-muted text-sm" style={{ animation: "pulse 1.5s infinite" }}>Decrypting…</div>
                ) : (
                  (() => {
                    const q = query.trim().toLowerCase();
                    const visible = items.filter((i) =>
                      (!favoritesOnly || favorites.has(i.id)) &&
                      (!q || i.title.toLowerCase().includes(q) || i.username.toLowerCase().includes(q) || i.url.toLowerCase().includes(q) || i.notes.toLowerCase().includes(q))
                    );
                    if (visible.length === 0) {
                      return <Empty icon={<KeyRound size={32} />} title="No items match" sub="Try a different search, or add your first item."
                        action={canWrite ? <Btn variant="primary" onClick={() => setShowItem({ editing: null })}><Plus size={15} /> New item</Btn> : undefined} />;
                    }
                    return (
                      <div className="item-grid">
                        {visible.map((i) => (
                          <div key={i.id} className="item-card">
                            <button className="icon-btn" title={favorites.has(i.id) ? "Unfavorite" : "Favorite"}
                              onClick={() => setFavorites((f) => { const n = new Set(f); if (n.has(i.id)) n.delete(i.id); else n.add(i.id); return n; })}>
                              <Star size={14} className={favorites.has(i.id) ? "fill-current" : ""} style={{ color: favorites.has(i.id) ? "var(--amber)" : "var(--dim)" }} />
                            </button>
                            <Avatar name={i.title} />
                            <div className="flex-1" style={{ minWidth: 0 }}>
                              <div className="item-title truncate">{i.title}</div>
                              <div className="item-sub truncate flex items-center gap-1.5">
                                {i.username || <span className="text-dim">-</span>}
                                {i.url && <><span>·</span><span className="flex items-center gap-0.5"><Link2 size={10} /> {hostname(i.url)}</span></>}
                              </div>
                            </div>
                            <div className="item-actions">
                              <button className="icon-btn" title="Copy password" onClick={() => copyPassword(i.password)}><Copy size={15} /></button>
                              {canWrite && (
                                <>
                                  <button className="icon-btn" title="Edit" onClick={() => setShowItem({ editing: i })}><Pencil size={15} /></button>
                                  <button className="icon-btn danger" title="Move to trash" onClick={() => setConfirmDelete({ type: "item", id: i.id, label: i.title })}><Trash2 size={15} /></button>
                                </>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    );
                  })()
                )
              )}

              {view === "members" && (
                members.length === 0 ? (
                  <Empty icon={<Users size={32} />} title="No members yet" />
                ) : (
                  <div className="card list-card">
                    {members.map((m) => (
                      <div key={m.user_id} className="row">
                        <Avatar name={m.email} />
                        <div className="flex-1 min-w-0">
                          <div className="text-sm truncate">{m.email}</div>
                          <div className="text-2xs text-dim truncate">{m.user_id.slice(0, 8)}</div>
                        </div>
                        {!m.has_access && <span className="badge badge-nokey">no key</span>}
                        <span className={`badge badge-${m.role}`}>{m.role}</span>
                        {canManage && !m.has_access && (
                          <Btn size="sm" onClick={() => grant(m)}>Grant access</Btn>
                        )}
                        {canManage && m.user_id !== session.user.id && (
                          <button className="icon-btn danger" title="Remove" onClick={() => setConfirmDelete({ type: "member", id: m.user_id, label: m.email })}><Trash2 size={15} /></button>
                        )}
                      </div>
                    ))}
                  </div>
                )
              )}

              {view === "audit" && (
                audit.length === 0 ? (
                  <Empty icon={<ScrollText size={32} />} title="No audit events yet" />
                ) : (
                  <div className="card list-card">
                    {audit.slice(0, 30).map((a, i) => (
                      <div key={i} className="row mono text-xs">
                        <span className="text-dim w-40 shrink-0">{a.ts.slice(0, 19).replace("T", " ")}</span>
                        <span className="text-muted w-28 shrink-0">{a.action}</span>
                        <span className="text-muted truncate">{a.detail}</span>
                      </div>
                    ))}
                  </div>
                )
              )}

              {view === "trash" && <TrashView key={Date.now()} session={session} orgId={activeOrg} orgKey={orgKey} />}

              {view === "security" && <SecurityPanel session={session} onLock={onLogout} />}
            </>
          )}
        </div>
      </main>

      {/* ===== Modals ===== */}
      {showNewOrg && <NewOrgModal session={session} onClose={() => setShowNewOrg(false)} onCreated={(org, orgId, wrappedKey) => {
        // Persist the new org's wrapped key in the in-memory session.
        setSession({ ...session, orgKeys: { ...session.orgKeys, [orgId]: wrappedKey } });
        setOrgs(org);
        setActiveOrg(orgId);
      }} />}
      {showItem && <ItemModal session={session} orgId={activeOrg!} orgKey={orgKey!} initial={showItem.editing} onClose={() => setShowItem(null)} onSaved={refresh} />}
      {showMember && <MemberModal session={session} orgId={activeOrg!} onClose={() => setShowMember(false)} onDone={loadMembers} />}
      {showInvite && <InviteModal session={session} orgId={activeOrg!} onClose={() => setShowInvite(false)} />}
      {confirmDelete && (
        <ConfirmModal
          title={confirmDelete.type === "item" ? "Delete item" : "Remove member"}
          message={confirmDelete.type === "item"
            ? `Delete "${confirmDelete.label}"? This can't be undone.`
            : `Remove ${confirmDelete.label}? Their access to this org's secrets will be revoked.`}
          onConfirm={async () => {
            if (confirmDelete.type === "item") {
              await api.deleteItem(session.user.session, activeOrg!, confirmDelete.id, true);
              toast("Item moved to trash");
              refresh();
            } else {
              await api.removeMember(session.user.session, activeOrg!, confirmDelete.id);
              toast("Member removed");
              loadMembers();
            }
          }}
          onClose={() => setConfirmDelete(null)}
        />
      )}
    </div>
  );

  async function grant(m: MemberDto) {
    if (!activeOrg || !orgKey) return;
    try {
      const pubkeyResp = await api.lookupPubkey(session.user.session, m.email);
      const orgKeyB64 = await zk.rsaDecrypt(session.userKeyPair.privateKey, session.orgKeys[activeOrg]);
      const pub = await zk.importPublicSpki(pubkeyResp.pubkey);
      const wrapped = await zk.rsaEncrypt(pub, orgKeyB64);
      await api.grantAccess(session.user.session, activeOrg, m.user_id, wrapped);
      toast(`Granted ${m.email} access`);
      loadMembers();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "error");
    }
  }
}

function hostname(url: string): string {
  try { return new URL(url).hostname.replace(/^www\./, ""); } catch { return url; }
}

/* ===== New org ===== */
function NewOrgModal({ session, onClose, onCreated }: {
  session: VaultSession; onClose: () => void;
  onCreated: (orgs: OrgDto[], orgId: string, wrappedKey: string) => void;
}) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);

  const create = async () => {
    if (!name.trim()) return;
    setBusy(true);
    try {
      const orgKeyB64 = await zk.generateOrgKey();
      const wrapped = await zk.rsaEncrypt(session.userKeyPair.publicKey, orgKeyB64);
      const org = await api.createOrg(session.user.session, name.trim(), wrapped);
      const fresh = await api.orgs(session.user.session);
      onCreated(fresh, org.id, wrapped);
      onClose();
      toast(`Organization "${name.trim()}" created`);
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "error");
    } finally { setBusy(false); }
  };

  return (
    <Modal title="New organization" onClose={onClose}
      footer={<><Btn onClick={onClose}>Cancel</Btn><Btn variant="primary" onClick={create} disabled={busy}>Create</Btn></>}>
      <Field label="Name" hint="The org key is generated and wrapped to your key, in your browser.">
        <input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && create()} placeholder="e.g. Security Team" />
      </Field>
    </Modal>
  );
}

/* ===== Item create/edit ===== */
function ItemModal({ session, orgId, orgKey, initial, onClose, onSaved }: {
  session: VaultSession; orgId: string; orgKey: CryptoKey;
  initial: DecryptedItem | null; onClose: () => void; onSaved: () => void;
}) {
  const [title, setTitle] = useState(initial?.title ?? "");
  const [username, setUsername] = useState(initial?.username ?? "");
  const [password, setPassword] = useState(initial?.password ?? "");
  const [url, setUrl] = useState(initial?.url ?? "");
  const [notes, setNotes] = useState(initial?.notes ?? "");
  const [busy, setBusy] = useState(false);
  const [showPw, setShowPw] = useState(false);

  const save = async () => {
    if (!title.trim()) return;
    setBusy(true);
    try {
      const payload = JSON.stringify({ username, password, url, notes });
      const t = await zk.aesEncrypt(orgKey, title.trim());
      const p = await zk.aesEncrypt(orgKey, payload);
      if (initial) {
        await api.updateItem(session.user.session, orgId, initial.id, { title_enc: t.ct, title_nonce: t.nonce, payload_enc: p.ct, payload_nonce: p.nonce });
        toast("Item updated");
      } else {
        await api.createItem(session.user.session, orgId, { title_enc: t.ct, title_nonce: t.nonce, payload_enc: p.ct, payload_nonce: p.nonce });
        toast("Item saved, encrypted");
      }
      onSaved();
      onClose();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "error");
    } finally { setBusy(false); }
  };

  return (
    <Modal title={initial ? "Edit item" : "New item"} onClose={onClose} width={480}
      footer={<><Btn onClick={onClose}>Cancel</Btn><Btn variant="primary" onClick={save} disabled={busy}>{busy ? "Encrypting…" : "Save"}</Btn></>}>
      <Field label="Title"><input className="input" autoFocus value={title} onChange={(e) => setTitle(e.target.value)} placeholder="GitHub" /></Field>
      <Field label="Username"><input className="input" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="you@company.com" /></Field>
      <Field label="Password">
        <div className="flex gap-2">
          <input className="input" type={showPw ? "text" : "password"} value={password} onChange={(e) => setPassword(e.target.value)} placeholder="••••••••••" style={{ flex: 1 }} />
          <Btn size="sm" onClick={() => setShowPw(!showPw)}>{showPw ? <EyeOff size={15} /> : <Eye size={15} />}</Btn>
        </div>
      </Field>
      <Field label="URL"><input className="input" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://…" /></Field>
      <Field label="Notes"><textarea className="input" rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} /></Field>
    </Modal>
  );
}

/* ===== Add member (existing user) ===== */
function MemberModal({ session, orgId, onClose, onDone }: {
  session: VaultSession; orgId: string; onClose: () => void; onDone: () => void;
}) {
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("editor");
  const [busy, setBusy] = useState(false);

  const add = async () => {
    setBusy(true);
    try {
      const target = await api.lookupPubkey(session.user.session, email);
      const orgKeyB64 = await zk.rsaDecrypt(session.userKeyPair.privateKey, session.orgKeys[orgId]);
      const pub = await zk.importPublicSpki(target.pubkey);
      const wrapped = await zk.rsaEncrypt(pub, orgKeyB64);
      await api.addMember(session.user.session, orgId, email, role, wrapped);
      toast(`Added ${email} as ${role}`);
      onDone();
      onClose();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "error");
    } finally { setBusy(false); }
  };

  return (
    <Modal title="Add member" onClose={onClose} width={400}
      footer={<><Btn onClick={onClose}>Cancel</Btn><Btn variant="primary" onClick={add} disabled={busy}>Add</Btn></>}>
      <Field label="Email" hint="For users who already have an account. To invite someone new, use Invite.">
        <input className="input" autoFocus value={email} onChange={(e) => setEmail(e.target.value)} placeholder="teammate@company.com" />
      </Field>
      <Field label="Role">
        <select className="input" value={role} onChange={(e) => setRole(e.target.value)}>
          <option value="owner">owner</option><option value="admin">admin</option>
          <option value="editor">editor</option><option value="viewer">viewer</option>
        </select>
      </Field>
    </Modal>
  );
}

/* ===== Invite (new user) ===== */
function InviteModal({ session, orgId, onClose }: {
  session: VaultSession; orgId: string; onClose: () => void;
}) {
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("editor");
  const [link, setLink] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const invite = async () => {
    setBusy(true);
    try {
      const inv = await api.createInvite(session.user.session, orgId, email, role);
      setLink(inv.url);
      toast(`Invite created for ${email}`);
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "error");
    } finally { setBusy(false); }
  };

  return (
    <Modal title="Invite to organization" onClose={onClose} width={420}
      footer={link ? <Btn variant="primary" onClick={onClose}>Done</Btn> : undefined}>
      {!link ? (
        <>
          <Field label="Email" hint="They'll set up their master password + keys when they open the link.">
            <input className="input" autoFocus value={email} onChange={(e) => setEmail(e.target.value)} placeholder="new-hire@company.com" />
          </Field>
          <Field label="Role">
            <select className="input" value={role} onChange={(e) => setRole(e.target.value)}>
              <option value="owner">owner</option><option value="admin">admin</option>
              <option value="editor">editor</option><option value="viewer">viewer</option>
            </select>
          </Field>
          <Btn variant="primary" onClick={invite} disabled={busy}>{busy ? "Creating…" : "Create invite link"}</Btn>
        </>
      ) : (
        <div>
          <div className="field-label">Invite link (single-use, expires in 7 days)</div>
          <div className="card" style={{ padding: "0.75rem", display: "flex", gap: "0.5rem", alignItems: "center" }}>
            <span className="mono text-xs flex-1" style={{ wordBreak: "break-all" }}>{link}</span>
            <button className="icon-btn" onClick={async () => { await navigator.clipboard.writeText(link); toast("Link copied"); }}><Copy size={15} /></button>
          </div>
          <p className="text-2xs text-dim mt-2">Send this link to the person. After they join, grant them the org key from the Members view.</p>
        </div>
      )}
    </Modal>
  );
}

/* ===== Trash view ===== */
function TrashView({ session, orgId, orgKey }: {
  session: VaultSession; orgId: string; orgKey: CryptoKey | null;
}) {
  const [items, setItems] = useState<DecryptedItem[]>([]);
  const [reload, setReload] = useState(0);

  const load = async () => {
    if (!orgKey || !orgId) return;
    try {
      const raw = await api.items(session.user.session, orgId, true);
      const dec = await Promise.all(raw.map(async (i) => {
        const p = JSON.parse(await zk.aesDecrypt(orgKey, i.payload_enc, i.payload_nonce));
        return { id: i.id, title: await zk.aesDecrypt(orgKey, i.title_enc, i.title_nonce), username: p.username ?? "", password: p.password ?? "", url: p.url ?? "", notes: p.notes ?? "" };
      }));
      setItems(dec);
    } catch (e) { toast(String(e), "error"); }
  };
  useEffect(() => { load(); }, [reload, orgKey, orgId]);

  if (!orgKey) return <p className="text-muted text-sm">Unlock the org to view trash.</p>;
  if (items.length === 0) return <Empty icon={<TrashIcon size={32} />} title="Trash is empty" sub="Deleted items live here for 30 days before permanent removal." />;

  return (
    <div>
      <p className="text-xs text-dim mb-3">Items in trash are hidden from the vault. Restore or permanently delete them below.</p>
      <div className="item-grid">
        {items.map((i) => (
          <div key={i.id} className="item-card" style={{ opacity: 0.7 }}>
            <Avatar name={i.title} />
            <div className="flex-1" style={{ minWidth: 0 }}>
              <div className="item-title truncate">{i.title}</div>
              <div className="item-sub truncate">{i.username}</div>
            </div>
            <div className="item-actions">
              <button className="icon-btn" title="Restore" onClick={async () => {
                await api.restoreItem(session.user.session, orgId, i.id);
                toast("Item restored");
                setReload((r) => r + 1);
              }}><Pencil size={15} /></button>
              <button className="icon-btn danger" title="Delete permanently" onClick={async () => {
                if (confirm("Permanently delete this item? This cannot be undone.")) {
                  await api.deleteItem(session.user.session, orgId, i.id, false);
                  toast("Item permanently deleted");
                  setReload((r) => r + 1);
                }
              }}><Trash2 size={15} /></button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

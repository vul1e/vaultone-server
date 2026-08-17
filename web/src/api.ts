// Typed API client for the VaultOne server.

export interface UserRecord {
  id: string;
  email: string;
  session: string;
  jwt: string;
  pubkey: string;
  enc_privkey: string;
  enc_privkey_nonce: string;
  auth_salt: string;
  orgs: OrgDto[];
  /** Wrapped org keys: [{ org_id, wrapped }]. Unwrapped in memory only. */
  org_keys: { org_id: string; wrapped: string }[];
}

export interface OrgDto {
  id: string;
  name: string;
  role: string;
}

export interface MemberDto {
  user_id: string;
  email: string;
  role: string;
  has_access: boolean;
}

export interface ItemDto {
  id: string;
  org_id: string;
  title_enc: string;
  title_nonce: string;
  payload_enc: string;
  payload_nonce: string;
  created_at: number;
  updated_at: number;
}

export interface PubkeyResp {
  user_id: string;
  pubkey: string;
}

export interface SessionDto {
  token: string;
  user_agent: string;
  ip: string;
  created_at: number;
  last_seen: number;
  expires_at: number;
  current: boolean;
}

export interface PasswordPolicy {
  min_length: number;
  require_upper: boolean;
  require_lower: boolean;
  require_digit: boolean;
  require_symbol: boolean;
  min_strength: number;
}

export interface OrgSettings {
  password_policy: PasswordPolicy;
  auto_lock_seconds: number;
  require_2fa: boolean;
  password_history: number;
  block_breached: boolean;
}

const API_BASE = ""; // same origin (vite proxy in dev)

async function req<T>(path: string, opts: RequestInit = {}): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...opts,
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(body.error || `HTTP ${res.status}`);
  }
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

async function reqText(path: string, opts: RequestInit = {}): Promise<string> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...opts,
    headers: { ...(opts.headers || {}) },
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(body.error || `HTTP ${res.status}`);
  }
  return res.text();
}

export const api = {
  register: (body: Record<string, string>) =>
    req<UserRecord>("/api/register", { method: "POST", body: JSON.stringify(body) }),
  login: (body: { email: string; password: string }) =>
    req<UserRecord>("/api/login", { method: "POST", body: JSON.stringify(body) }),
  logout: (session: string) =>
    req<void>("/api/logout", { method: "POST", headers: { Authorization: `Bearer ${session}` } }),

  orgs: (session: string) =>
    req<OrgDto[]>("/api/orgs", { headers: { Authorization: `Bearer ${session}` } }),
  createOrg: (session: string, name: string, wrappedOrgKey: string) =>
    req<{ id: string; name: string }>("/api/orgs", {
      method: "POST",
      headers: { Authorization: `Bearer ${session}` },
      body: JSON.stringify({ name, wrapped_org_key: wrappedOrgKey }),
    }),
  members: (session: string, orgId: string) =>
    req<MemberDto[]>("/api/orgs/:id/members".replace(":id", orgId), {
      headers: { Authorization: `Bearer ${session}` },
    }),
  addMember: (session: string, orgId: string, email: string, role: string, wrappedOrgKey: string) =>
    req<void>(`/api/orgs/${orgId}/members`, {
      method: "POST",
      headers: { Authorization: `Bearer ${session}` },
      body: JSON.stringify({ email, role, wrapped_org_key: wrappedOrgKey }),
    }),
  removeMember: (session: string, orgId: string, userId: string) =>
    req<void>(`/api/orgs/${orgId}/members/${userId}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${session}` },
    }),
  lookupPubkey: (session: string, email: string) =>
    req<PubkeyResp>(`/api/users/lookup?email=${encodeURIComponent(email)}`, {
      headers: { Authorization: `Bearer ${session}` },
    }),

  items: (session: string, orgId: string, trash = false) =>
    req<ItemDto[]>(`/api/orgs/${orgId}/items${trash ? "?trash=1" : ""}`, { headers: { Authorization: `Bearer ${session}` } }),
  createItem: (session: string, orgId: string, item: { title_enc: string; title_nonce: string; payload_enc: string; payload_nonce: string }) =>
    req<ItemDto>(`/api/orgs/${orgId}/items`, {
      method: "POST",
      headers: { Authorization: `Bearer ${session}` },
      body: JSON.stringify(item),
    }),
  updateItem: (session: string, orgId: string, itemId: string, item: { title_enc: string; title_nonce: string; payload_enc: string; payload_nonce: string }) =>
    req<void>(`/api/orgs/${orgId}/items/${itemId}`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${session}` },
      body: JSON.stringify(item),
    }),
  deleteItem: (session: string, orgId: string, itemId: string, trash = true) =>
    req<void>(`/api/orgs/${orgId}/items/${itemId}${trash ? "?trash=1" : ""}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${session}` },
    }),
  restoreItem: (session: string, orgId: string, itemId: string) =>
    req<void>(`/api/orgs/${orgId}/items/${itemId}/restore`, {
      method: "POST",
      headers: { Authorization: `Bearer ${session}` },
    }),

  // org settings / policy
  orgSettings: (session: string, orgId: string) =>
    req<OrgSettings>(`/api/orgs/${orgId}/settings`, { headers: { Authorization: `Bearer ${session}` } }),
  putOrgSettings: (session: string, orgId: string, settings: OrgSettings) =>
    req<void>(`/api/orgs/${orgId}/settings`, { method: "PUT", headers: { Authorization: `Bearer ${session}` }, body: JSON.stringify(settings) }),

  // sessions / devices
  sessions: (session: string) =>
    req<SessionDto[]>("/api/sessions", { headers: { Authorization: `Bearer ${session}` } }),
  revokeSession: (session: string, token: string) =>
    req<void>(`/api/sessions/${encodeURIComponent(token)}`, { method: "DELETE", headers: { Authorization: `Bearer ${session}` } }),
  revokeAllSessions: (session: string) =>
    req<void>("/api/sessions", { method: "DELETE", headers: { Authorization: `Bearer ${session}` } }),

  // account
  changePassword: (session: string, body: Record<string, string>) =>
    req<void>("/api/me/password", { method: "POST", headers: { Authorization: `Bearer ${session}` }, body: JSON.stringify(body) }),
  exportAccount: (session: string) =>
    req<Record<string, unknown>>("/api/me/export", { headers: { Authorization: `Bearer ${session}` } }),
  deleteAccount: (session: string) =>
    req<void>("/api/me", { method: "DELETE", headers: { Authorization: `Bearer ${session}` } }),
  exportAudit: (session: string) =>
    reqText("/api/audit/export", { headers: { Authorization: `Bearer ${session}` } }),

  audit: (session: string) =>
    req<{ ts: string; actor: string; action: string; detail: string }[]>("/api/audit", {
      headers: { Authorization: `Bearer ${session}` },
    }),

  // --- admin provisioning ---
  me: (session: string) =>
    req<UserRecord>("/api/me", { headers: { Authorization: `Bearer ${session}` } }),
  setKeys: (session: string, body: Record<string, string>) =>
    req<UserRecord>("/api/me/keys", { method: "POST", headers: { Authorization: `Bearer ${session}` }, body: JSON.stringify(body) }),
  createInvite: (session: string, orgId: string, email: string, role: string) =>
    req<{ token: string; email: string; org_id: string; role: string; expires_at: number; url: string }>(
      `/api/orgs/${orgId}/invites`,
      { method: "POST", headers: { Authorization: `Bearer ${session}` }, body: JSON.stringify({ email, role }) }
    ),
  getInvite: (token: string) =>
    req<{ email: string; org_id: string; org_name: string; role: string; expires_at: number }>(`/api/invites/${token}`),
  acceptInvite: (token: string, body: Record<string, string>) =>
    req<UserRecord>(`/api/invites/${token}/accept`, { method: "POST", body: JSON.stringify(body) }),
  grantAccess: (session: string, orgId: string, userId: string, wrappedOrgKey: string) =>
    req<void>(`/api/orgs/${orgId}/members/${userId}/grant`, {
      method: "POST",
      headers: { Authorization: `Bearer ${session}` },
      body: JSON.stringify({ wrapped_org_key: wrappedOrgKey }),
    }),
};

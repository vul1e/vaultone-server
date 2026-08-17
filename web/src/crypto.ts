//! Zero-knowledge crypto for the browser, using the Web Crypto API.
//!
//! Protocol:
//!   1. From the master password, derive a 256-bit `master_key` with PBKDF2
//!      (SHA-256, high iterations). A separate salt + iteration count is used
//!      for the `auth_verifier` the server stores.
//!   2. Each user generates an RSA-OAEP-4096 keypair. The private key is
//!      exported (PKCS#8), encrypted with AES-256-GCM under `master_key`, and
//!      only the ciphertext is sent to the server.
//!   3. Each organization has a random 256-bit `org_key` (AES-256-GCM). Vault
//!      items are encrypted with the org key. The org key is shared by
//!      wrapping it with each member's RSA public key, the server stores the
//!      wrapped ciphertext only.
//!
//! Nothing here sends plaintext anywhere; callers pass ciphertext to the API.

const PBKDF2_ITERATIONS = 600_000;
const AES = "AES-GCM";
const RSA_HASH = "SHA-256";

const b64 = {
  enc: (b: ArrayBuffer | Uint8Array) => {
    const bytes = b instanceof Uint8Array ? b : new Uint8Array(b);
    let s = "";
    bytes.forEach((x) => (s += String.fromCharCode(x)));
    return btoa(s);
  },
  dec: (s: string) => {
    const bin = atob(s);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  },
};

/** Derive a raw 256-bit key from a password + salt (client-side only). */
export async function deriveKey(password: string, saltB64: string): Promise<CryptoKey> {
  const salt = b64.dec(saltB64);
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    base,
    { name: AES, length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

/** PBKDF2 verifier string sent to the server (never the password). */
export async function authVerifier(password: string, saltB64: string): Promise<string> {
  const salt = b64.dec(saltB64);
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" }, base, 256);
  return b64.enc(bits);
}

/** AES-256-GCM encrypt → { ciphertext, nonce } (both base64). */
export async function aesEncrypt(key: CryptoKey, plaintext: string): Promise<{ ct: string; nonce: string }> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: AES, iv: nonce }, key, new TextEncoder().encode(plaintext));
  return { ct: b64.enc(ct), nonce: b64.enc(nonce) };
}

export async function aesDecrypt(key: CryptoKey, ctB64: string, nonceB64: string): Promise<string> {
  const pt = await crypto.subtle.decrypt({ name: AES, iv: b64.dec(nonceB64).buffer }, key, b64.dec(ctB64).buffer);
  return new TextDecoder().decode(pt);
}

/** Generate an RSA-OAEP-4096 keypair. */
export async function generateKeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]), hash: RSA_HASH },
    true,
    ["encrypt", "decrypt"]
  );
}

/** Export public key as SPKI base64 (sent to the server). */
export async function exportPublicSpki(pub: CryptoKey): Promise<string> {
  const spki = await crypto.subtle.exportKey("spki", pub);
  return b64.enc(spki);
}

/** Export private key as PKCS#8 bytes (to be encrypted client-side). */
export async function exportPrivatePkcs8(priv: CryptoKey): Promise<Uint8Array> {
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", priv);
  return new Uint8Array(pkcs8);
}

/** Import an RSA public key from SPKI base64. */
export async function importPublicSpki(spkiB64: string): Promise<CryptoKey> {
  const buf = b64.dec(spkiB64);
  return crypto.subtle.importKey("spki", buf.buffer as ArrayBuffer, { name: "RSA-OAEP", hash: RSA_HASH }, true, ["encrypt"]);
}

/** Import an RSA private key from PKCS#8 bytes. */
export async function importPrivatePkcs8(bytes: Uint8Array): Promise<CryptoKey> {
  const buf = new Uint8Array(bytes);
  return crypto.subtle.importKey("pkcs8", buf.buffer as ArrayBuffer, { name: "RSA-OAEP", hash: RSA_HASH }, false, ["decrypt"]);
}

/** Encrypt `plaintext` with an RSA public key (for org-key wrapping). */
export async function rsaEncrypt(pub: CryptoKey, plaintext: string): Promise<string> {
  const ct = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pub, new TextEncoder().encode(plaintext));
  return b64.enc(ct);
}

/** Decrypt an RSA ciphertext with a private key. */
export async function rsaDecrypt(priv: CryptoKey, ctB64: string): Promise<string> {
  const pt = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, priv, b64.dec(ctB64).buffer as ArrayBuffer);
  return new TextDecoder().decode(pt);
}

/** Encrypt a Uint8Array with AES (used to wrap private keys). */
export async function aesEncryptBytes(key: CryptoKey, bytes: Uint8Array): Promise<{ ct: string; nonce: string }> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: AES, iv: nonce }, key, bytes.buffer as ArrayBuffer);
  return { ct: b64.enc(ct), nonce: b64.enc(nonce) };
}

export async function aesDecryptBytes(key: CryptoKey, ctB64: string, nonceB64: string): Promise<Uint8Array> {
  const pt = await crypto.subtle.decrypt({ name: AES, iv: b64.dec(nonceB64).buffer }, key, b64.dec(ctB64).buffer);
  return new Uint8Array(pt);
}

/** Generate a random 256-bit org key and export it as a raw base64 string. */
export async function generateOrgKey(): Promise<string> {
  const key = await crypto.subtle.generateKey({ name: AES, length: 256 }, true, ["encrypt", "decrypt"]);
  const raw = await crypto.subtle.exportKey("raw", key);
  return b64.enc(raw);
}

/** Import a raw org key (base64) for item encryption. */
export async function importOrgKey(orgKeyB64: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", b64.dec(orgKeyB64), { name: AES }, false, ["encrypt", "decrypt"]);
}

export { b64 };

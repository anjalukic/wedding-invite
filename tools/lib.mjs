// Shared crypto for the build and check scripts (invites, embedded images, encrypted videos).
// Uses Web Crypto (globalThis.crypto), the same API the browser uses in docs/app.js,
// so both sides follow exactly the same steps.
//
// Scheme:
//   key     16 random bytes (AES-128-GCM), written into the link as base64url (22 chars)
//   file id first 16 hex chars of SHA-256(key); the encrypted file is docs/i/<id>.enc
//   file    {"v":1,"iv":"<12 bytes, base64url>","ct":"<ciphertext + GCM tag, base64url>"}

import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import path from 'node:path';

const { subtle } = globalThis.crypto;

const IMAGE_TYPES = { '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png', '.webp': 'image/webp' };
export const VIDEO_TYPES = { '.mp4': 'video/mp4' };

// Replaces every "image": "<file name>" in the details with the image itself (a data: URI),
// read from private/images/. Images travel inside the encrypted files, never as public files.
// Every "video": "<file name>" becomes { src, key, type }: where its encrypted copy is and the key
// to open it (see videoFiles below). `videos` maps file names to those, as made by videoFiles().
export async function resolveImages(value, imageDir, videos = {}) {
  if (Array.isArray(value)) return Promise.all(value.map((v) => resolveImages(v, imageDir, videos)));
  if (!value || typeof value !== 'object') return value;
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (k === 'image' && typeof v === 'string') {
      const type = IMAGE_TYPES[path.extname(v).toLowerCase()];
      if (!type) throw new Error(`unsupported image type: ${v}`);
      const bytes = await readFile(path.join(imageDir, v));
      out[k] = `data:${type};base64,${bytes.toString('base64')}`;
    } else if (k === 'video' && typeof v === 'string') {
      const f = videos[v];
      if (!f) throw new Error(`no key for video ${v} (run node tools/build.mjs)`);
      out[k] = { src: f.src, key: f.key, type: f.type };
    } else {
      out[k] = await resolveImages(v, imageDir, videos);
    }
  }
  return out;
}

/* ---------- Videos ----------
   Videos are too big to travel inside every guest's file, so each one is encrypted once, with its own
   random key, into docs/m/<id>.enc (binary: 12-byte IV, then ciphertext + GCM tag). The id is derived
   from the key like a guest's file id, so it says nothing about the video. Each guest's (encrypted)
   file carries the video's address and key, so a video can only be opened with a guest's link. */

// The video file names used anywhere in the details.
export function videoNames(value, out = new Set()) {
  if (Array.isArray(value)) value.forEach((v) => videoNames(v, out));
  else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      if (k === 'video' && typeof v === 'string') out.add(v);
      else videoNames(v, out);
    }
  }
  return out;
}

// For each video name: its key (from `keys`, a { name: key } map), public address and type.
export async function videoFiles(names, keys) {
  const out = {};
  for (const name of names) {
    const type = VIDEO_TYPES[path.extname(name).toLowerCase()];
    if (!type) throw new Error(`unsupported video type: ${name}`);
    if (!keys[name]) continue;
    const id = await fileIdFor(keyFromString(keys[name]));
    out[name] = { key: keys[name], type, file: `${id}.enc`, src: `m/${id}.enc` };
  }
  return out;
}

// The address a guest's file points to: the encrypted file plus a fingerprint of it, so browsers
// fetch a changed video instead of reusing a cached copy (like the version stamps on the code).
export function withVersion(f, encryptedBytes) {
  return { ...f, src: `m/${f.file}?v=${createHash('sha256').update(encryptedBytes).digest('hex').slice(0, 10)}` };
}

export async function encryptBytes(keyBytes, bytes) {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, await importKey(keyBytes, 'encrypt'), bytes));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv); out.set(ct, iv.length);
  return out;
}

export async function decryptBytes(keyBytes, file) {
  const bytes = new Uint8Array(file);
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12) }, await importKey(keyBytes, 'decrypt'), bytes.subarray(12));
  return new Uint8Array(pt);
}

// Version stamps: index.html loads the code as "app.js?v=<fingerprint>" (same for style.css). The
// fingerprint comes from the file's contents, so any change gives a new address and browsers fetch
// the new code instead of reusing a cached old copy (which could otherwise meet newer content).
export const STAMPED_ASSETS = ['style.css', 'app.js'];

// index.html as it should be, with each stamp matching the current file.
export async function stampedIndex(docsDir) {
  let html = await readFile(path.join(docsDir, 'index.html'), 'utf8');
  for (const name of STAMPED_ASSETS) {
    const version = createHash('sha256').update(await readFile(path.join(docsDir, name))).digest('hex').slice(0, 10);
    const ref = new RegExp(`(["'])${name.replace('.', '\\.')}(\\?v=[0-9a-f]*)?\\1`, 'g');
    html = html.replace(ref, `$1${name}?v=${version}$1`);
  }
  return html;
}

export const KEY_BYTES = 16;
export const KEY_PATTERN = /^[A-Za-z0-9_-]{22}$/;

export function newKey() {
  return globalThis.crypto.getRandomValues(new Uint8Array(KEY_BYTES));
}

export function keyToString(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

export function keyFromString(s) {
  if (!KEY_PATTERN.test(s)) throw new Error(`malformed key: ${s}`);
  const bytes = new Uint8Array(Buffer.from(s, 'base64url'));
  if (bytes.length !== KEY_BYTES) throw new Error(`key has ${bytes.length} bytes, expected ${KEY_BYTES}`);
  return bytes;
}

export async function fileIdFor(keyBytes) {
  const digest = new Uint8Array(await subtle.digest('SHA-256', keyBytes));
  return Buffer.from(digest).toString('hex').slice(0, 16);
}

async function importKey(keyBytes, usage) {
  return subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, [usage]);
}

export async function encryptJson(keyBytes, value) {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(value));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, await importKey(keyBytes, 'encrypt'), plaintext));
  return { v: 1, iv: Buffer.from(iv).toString('base64url'), ct: Buffer.from(ct).toString('base64url') };
}

// Sections of details.json that only some guests get, and which guests get them (from guests.json):
//   stay     a note shown inside the card that has "includeStay": true.
//            Only guests with "stay": true (required on every guest).
export const OPTIONAL_SECTIONS = {
  stay: (g) => g.stay === true,
};
export const SECTION_NAMES = Object.keys(OPTIONAL_SECTIONS);
export const gets = (guest, name) => OPTIONAL_SECTIONS[name](guest);

// What one guest's file contains: everything in details.json, the names for the envelope, and each
// optional section only if the guest gets it. Guests who don't get a section don't get its text,
// so their file holds no trace of it.
export function payloadFor(details, guest) {
  const payload = { guest: { names: guest.names } };
  for (const [k, v] of Object.entries(details)) if (!SECTION_NAMES.includes(k)) payload[k] = v;
  for (const name of SECTION_NAMES) if (gets(guest, name) && details[name]) payload[name] = details[name];
  return payload;
}

export async function decryptJson(keyBytes, file) {
  if (file?.v !== 1) throw new Error('unknown file version');
  const iv = new Uint8Array(Buffer.from(file.iv, 'base64url'));
  const ct = new Uint8Array(Buffer.from(file.ct, 'base64url'));
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv }, await importKey(keyBytes, 'decrypt'), ct);
  return JSON.parse(new TextDecoder().decode(pt));
}

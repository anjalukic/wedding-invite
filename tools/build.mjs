#!/usr/bin/env node
// Encrypts one invitation per guest entry and prints the links.
//
//   node tools/build.mjs                      build, verify, print local links
//   node tools/build.mjs --base <url>         print links for another base URL
//   node tools/build.mjs --rotate <guest-id>  give that guest a new key (old link stops working)
//
// Reads (private, never committed):
//   private/details.json  the invitation content. Its "stay" section goes only to guests with "stay": true.
//   private/guests.json   [{ "id": "short-slug", "names": "Shown on the envelope", "stay": true|false }]
//   private/images/, private/videos/  the photos and videos the details name
// Writes:
//   private/keys.json        one key per guest id. Back it up: losing it means sending everyone new links.
//   private/video-keys.json  one key per video (new keys only change the video files, not the links).
//   docs/i/<id>.enc          one encrypted file per guest (public, unreadable without the link)
//   docs/m/<id>.enc          one encrypted file per video (its key is inside the guests' files)

import { readFile, writeFile, readdir, unlink, mkdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { newKey, keyToString, keyFromString, fileIdFor, encryptJson, decryptJson, encryptBytes, decryptBytes, withVersion, payloadFor, resolveImages, videoNames, videoFiles, SECTION_NAMES, gets, stampedIndex } from './lib.mjs';
import { verify } from './check.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PATHS = {
  details: path.join(ROOT, 'private', 'details.json'),
  guests: path.join(ROOT, 'private', 'guests.json'),
  keys: path.join(ROOT, 'private', 'keys.json'),
  videoKeys: path.join(ROOT, 'private', 'video-keys.json'),
  images: path.join(ROOT, 'private', 'images'),
  videos: path.join(ROOT, 'private', 'videos'),
  out: path.join(ROOT, 'docs', 'i'),
  media: path.join(ROOT, 'docs', 'm'),
  docs: path.join(ROOT, 'docs'),
};
const DEFAULT_BASE = 'http://localhost:8000/';

function parseArgs(argv) {
  const args = { base: DEFAULT_BASE, rotate: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--base') args.base = argv[++i];
    else if (a === '--rotate') args.rotate.push(argv[++i]);
    else throw new Error(`unknown argument: ${a}`);
  }
  if (!args.base || args.rotate.some((r) => !r)) throw new Error('--base and --rotate need a value');
  if (!args.base.endsWith('/')) args.base += '/';
  return args;
}

async function readJson(file, fallback) {
  if (!existsSync(file)) {
    if (fallback !== undefined) return fallback;
    throw new Error(`missing ${path.relative(ROOT, file)} (copy the example from tools/examples/)`);
  }
  return JSON.parse(await readFile(file, 'utf8'));
}

function validateGuests(guests) {
  if (!Array.isArray(guests) || guests.length === 0) throw new Error('guests.json must be a non-empty array');
  const seen = new Set();
  for (const g of guests) {
    if (!/^[a-z0-9-]+$/.test(g.id ?? '')) throw new Error(`guest id must be a lowercase slug: ${JSON.stringify(g.id)}`);
    if (seen.has(g.id)) throw new Error(`duplicate guest id: ${g.id}`);
    seen.add(g.id);
    if (typeof g.names !== 'string' || !g.names.trim()) throw new Error(`guest ${g.id} needs "names"`);
    if (typeof g.stay !== 'boolean') throw new Error(`guest ${g.id} needs "stay": true or false`);
    const unknown = Object.keys(g).filter((k) => !['id', 'names', 'stay'].includes(k));
    if (unknown.length) throw new Error(`guest ${g.id}: unknown field(s) ${unknown.join(', ')}`);
  }
}

async function writeIfChanged(file, keyBytes, payload) {
  if (existsSync(file)) {
    try {
      const current = await decryptJson(keyBytes, JSON.parse(await readFile(file, 'utf8')));
      if (JSON.stringify(current) === JSON.stringify(payload)) return 'unchanged';
    } catch { /* unreadable or stale: rewrite */ }
  }
  await writeFile(file, JSON.stringify(await encryptJson(keyBytes, payload)) + '\n');
  return 'written';
}

// Encrypts each video the details use into docs/m/ (once, shared by all guests; the key travels inside
// each guest's encrypted file). Keeps existing keys, so unchanged videos aren't rewritten.
async function buildVideos(details) {
  const names = [...videoNames(details)];
  const keys = await readJson(PATHS.videoKeys, {});
  for (const name of Object.keys(keys)) if (!names.includes(name)) delete keys[name];
  for (const name of names) if (!keys[name]) keys[name] = keyToString(newKey());
  await writeFile(PATHS.videoKeys, JSON.stringify(keys, null, 2) + '\n', { mode: 0o600 });

  const files = await videoFiles(names, keys);
  await mkdir(PATHS.media, { recursive: true });
  for (const [name, f] of Object.entries(files)) {
    const bytes = await readFile(path.join(PATHS.videos, name));
    const keyBytes = keyFromString(f.key);
    const target = path.join(PATHS.media, f.file);
    let same = false;
    if (existsSync(target)) {
      try { same = Buffer.from(await decryptBytes(keyBytes, await readFile(target))).equals(bytes); } catch { /* rewrite */ }
    }
    if (!same) await writeFile(target, await encryptBytes(keyBytes, bytes));
    files[name] = withVersion(f, await readFile(target));
    console.log(`Video ${name}: docs/m/${f.file} (${same ? 'unchanged' : 'written'}, ${Math.round(bytes.length / 1024)} KB)`);
  }
  const expected = new Set(Object.values(files).map((f) => f.file));
  for (const f of await readdir(PATHS.media)) {
    if (f.endsWith('.enc') && !expected.has(f)) {
      await unlink(path.join(PATHS.media, f));
      console.log(`Deleted stale file docs/m/${f}`);
    }
  }
  return files;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const details = await readJson(PATHS.details);
  const guests = await readJson(PATHS.guests);
  validateGuests(guests);
  for (const name of SECTION_NAMES) {
    if (guests.some((g) => gets(g, name)) && !details[name]) throw new Error(`some guests should get "${name}" but details.json has no "${name}" section`);
  }
  const videos = await buildVideos(details);
  const resolved = await resolveImages(details, PATHS.images, videos);

  const keys = await readJson(PATHS.keys, {});
  const ids = new Set(guests.map((g) => g.id));

  for (const id of args.rotate) {
    if (!ids.has(id)) throw new Error(`--rotate: no guest with id ${id}`);
    delete keys[id];
    console.log(`Rotated key for ${id}; their old link no longer works.`);
  }
  for (const id of Object.keys(keys)) {
    if (!ids.has(id)) {
      delete keys[id];
      console.log(`Removed key for ${id} (no longer in guests.json); their link no longer works.`);
    }
  }
  for (const g of guests) if (!keys[g.id]) keys[g.id] = keyToString(newKey());

  // Save keys before touching the encrypted files, so a crash can't leave files nobody can open.
  await writeFile(PATHS.keys, JSON.stringify(keys, null, 2) + '\n', { mode: 0o600 });

  await mkdir(PATHS.out, { recursive: true });
  const expected = new Set();
  const rows = [];
  for (const g of guests) {
    const keyBytes = keyFromString(keys[g.id]);
    const fileId = await fileIdFor(keyBytes);
    expected.add(`${fileId}.enc`);
    const file = path.join(PATHS.out, `${fileId}.enc`);
    const status = await writeIfChanged(file, keyBytes, payloadFor(resolved, g));
    const kb = Math.round((await readFile(file)).length / 1024);
    rows.push({ g, link: `${args.base}#${keys[g.id]}`, status: `${status}, ${kb} KB` });
  }
  for (const f of await readdir(PATHS.out)) {
    if (f.endsWith('.enc') && !expected.has(f)) {
      await unlink(path.join(PATHS.out, f));
      console.log(`Deleted stale file docs/i/${f}`);
    }
  }

  // Point index.html at the current versions of the code (see stampedIndex in lib.mjs).
  const indexFile = path.join(PATHS.docs, 'index.html');
  const index = await stampedIndex(PATHS.docs);
  if (index !== await readFile(indexFile, 'utf8')) {
    await writeFile(indexFile, index);
    console.log('Updated the code version stamps in docs/index.html.');
  }

  console.log('\nInvites:');
  for (const { g, link, status } of rows) {
    const extras = SECTION_NAMES.filter((name) => gets(g, name)).map((name) => `  [+ ${name}]`).join('');
    console.log(`  ${g.names}${extras}  (${status})\n    ${link}`);
  }

  const problems = await verify();
  if (problems.length) {
    console.error('\nVERIFY FAILED:');
    for (const p of problems) console.error(`  - ${p}`);
    process.exit(1);
  }
  console.log(`\nVerified: every invite and video decrypts, ${SECTION_NAMES.join(' and ')} sections only where intended, no plain-text details in public files (docs/, tools/, .gitignore).`);
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});

#!/usr/bin/env node
// Safety checks, run automatically at the end of build.mjs, or on their own:
//   node tools/check.mjs
//
// 1. Every guest's file exists and decrypts with their key to exactly what build.mjs would produce.
// 2. Each optional section ("stay") is present only for the guests meant to get it
//    (see OPTIONAL_SECTIONS in lib.mjs), and none of its text turns up in other guests' files.
// 3. No other .enc files are lying around in docs/i/.
// 4. Every video the details use has its encrypted copy in docs/m/, which decrypts to exactly the file in
//    private/videos/; no other .enc files are lying around in docs/m/.
// 5. docs/index.html loads the current versions of app.js and style.css (version stamps; see lib.mjs).
// 6. Leak scan: no text value from private/ (details, names, keys) appears in plain text in any public
//    file: docs/ (except the .enc files), tools/ and .gitignore, i.e. everything the repo publishes.

import { readFile, readdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { keyFromString, fileIdFor, decryptJson, decryptBytes, withVersion, payloadFor, resolveImages, videoNames, videoFiles, SECTION_NAMES, gets, stampedIndex } from './lib.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const P = {
  details: path.join(ROOT, 'private', 'details.json'),
  guests: path.join(ROOT, 'private', 'guests.json'),
  keys: path.join(ROOT, 'private', 'keys.json'),
  videoKeys: path.join(ROOT, 'private', 'video-keys.json'),
  images: path.join(ROOT, 'private', 'images'),
  videos: path.join(ROOT, 'private', 'videos'),
  out: path.join(ROOT, 'docs', 'i'),
  media: path.join(ROOT, 'docs', 'm'),
  docs: path.join(ROOT, 'docs'),
  tools: path.join(ROOT, 'tools'),
  gitignore: path.join(ROOT, '.gitignore'),
};
const MIN_LEAK_LENGTH = 5;

const readJson = async (f) => JSON.parse(await readFile(f, 'utf8'));

// Fields that describe layout, not content. Their values ("timeline", "info", …) also appear
// in the public code on purpose, so the leak scan skips them.
const STRUCTURAL_KEYS = new Set(['type', 'image']);

function stringLeaves(value, out = []) {
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) value.forEach((v) => stringLeaves(v, out));
  else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) if (!STRUCTURAL_KEYS.has(k)) stringLeaves(v, out);
  }
  return out;
}

async function filesUnder(dir) {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...(await filesUnder(full)));
    else out.push(full);
  }
  return out;
}

export async function verify() {
  const problems = [];
  const details = await readJson(P.details);
  const guests = await readJson(P.guests);
  const keys = existsSync(P.keys) ? await readJson(P.keys) : {};
  const videoKeys = existsSync(P.videoKeys) ? await readJson(P.videoKeys) : {};

  // Videos first: the guests' files carry their addresses and keys.
  const names = [...videoNames(details)];
  const videos = await videoFiles(names, videoKeys);
  for (const name of names) {
    const f = videos[name];
    if (!f) { problems.push(`video ${name}: no key in video-keys.json; run node tools/build.mjs`); continue; }
    const file = path.join(P.media, f.file);
    if (!existsSync(file)) { problems.push(`video ${name}: docs/m/${f.file} is missing`); continue; }
    try {
      const enc = await readFile(file);
      videos[name] = withVersion(f, enc);
      const pt = await decryptBytes(keyFromString(f.key), enc);
      if (!Buffer.from(pt).equals(await readFile(path.join(P.videos, name)))) problems.push(`video ${name}: docs/m/${f.file} is out of date; run node tools/build.mjs`);
    } catch { problems.push(`video ${name}: docs/m/${f.file} does not decrypt with its key`); }
  }
  if (existsSync(P.media)) {
    const expected = new Set(Object.values(videos).map((f) => f.file));
    for (const f of await readdir(P.media)) {
      if (f.endsWith('.enc') && !expected.has(f)) problems.push(`docs/m/${f} doesn't belong to any video`);
    }
  }
  if (problems.length) return problems; // the guests' files can't be checked against missing videos

  const resolved = await resolveImages(details, P.images, videos);

  const expectedFiles = new Set();
  for (const g of guests) {
    if (!keys[g.id]) { problems.push(`${g.id}: no key in keys.json`); continue; }
    const keyBytes = keyFromString(keys[g.id]);
    const name = `${await fileIdFor(keyBytes)}.enc`;
    expectedFiles.add(name);
    const file = path.join(P.out, name);
    if (!existsSync(file)) { problems.push(`${g.id}: docs/i/${name} is missing`); continue; }
    let data;
    try { data = await decryptJson(keyBytes, await readJson(file)); }
    catch { problems.push(`${g.id}: docs/i/${name} does not decrypt with their key`); continue; }

    if (data.guest?.names !== g.names) problems.push(`${g.id}: envelope names don't match guests.json`);
    const blob = JSON.stringify(data);
    for (const name of SECTION_NAMES) {
      if (gets(g, name) && !data[name]) problems.push(`${g.id}: should have the ${name} section but doesn't`);
      if (gets(g, name)) continue;
      if (name in data) problems.push(`${g.id}: has a ${name} section but shouldn't`);
      for (const s of stringLeaves(details[name] ?? {})) {
        if (s.length >= MIN_LEAK_LENGTH && blob.includes(s)) problems.push(`${g.id}: contains ${name} text "${s}"`);
      }
    }
    if (JSON.stringify(data) !== JSON.stringify(payloadFor(resolved, g))) {
      problems.push(`${g.id}: file is out of date; run node tools/build.mjs`);
    }
  }

  if (existsSync(P.out)) {
    for (const f of await readdir(P.out)) {
      if (f.endsWith('.enc') && !expectedFiles.has(f)) problems.push(`docs/i/${f} doesn't belong to any guest`);
    }
  }

  if (await readFile(path.join(P.docs, 'index.html'), 'utf8') !== await stampedIndex(P.docs)) {
    problems.push('docs/index.html: the code version stamps are out of date; run node tools/build.mjs');
  }

  const secrets = [...stringLeaves(details), ...guests.map((g) => g.names), ...guests.map((g) => g.id), ...Object.values(keys), ...Object.values(videoKeys)]
    .filter((s) => s.length >= MIN_LEAK_LENGTH);
  const publicFiles = [...(await filesUnder(P.docs)), ...(await filesUnder(P.tools)), P.gitignore];
  for (const file of publicFiles) {
    if (file.endsWith('.enc')) continue;
    const text = await readFile(file, 'utf8').catch(() => '');
    for (const s of secrets) {
      if (text.includes(s)) problems.push(`plain-text leak: "${s}" appears in ${path.relative(ROOT, file)}`);
    }
  }
  return problems;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const problems = await verify();
  if (problems.length) {
    console.error('Problems:');
    for (const p of problems) console.error(`  - ${p}`);
    process.exit(1);
  }
  console.log('All checks passed.');
}

// Encrypts data.json into data.enc, which is what the app downloads.
// data.json stays on this computer only (it is in .gitignore).
//
// Usage:  node encrypt.mjs
// It asks for the passphrase (twice). Run it again whenever data.json changes,
// then commit and push data.enc.
import { readFileSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { webcrypto as crypto } from 'node:crypto';
import { createInterface } from 'node:readline';

const ITER = 600000; // must match index.html

function ask(q) {
  return new Promise(res => {
    const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    rl._writeToOutput = s => { if (s.startsWith(q)) rl.output.write(q); }; // hide typing
    rl.question(q, a => { rl.close(); process.stdout.write('\n'); res(a); });
  });
}

const pass = process.env.FN_PASS || await (async () => {
  const a = await ask('Passphrase: ');
  const b = await ask('Again: ');
  if (a !== b) { console.error('Passphrases do not match.'); process.exit(1); }
  return a;
})();
if (!pass) { console.error('Empty passphrase.'); process.exit(1); }
if (pass.length < 10) console.warn('Warning: short passphrases can be guessed quickly. 10+ characters is safer.');

const plain = gzipSync(readFileSync(new URL('./data.json', import.meta.url)), { level: 9 });
const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));

const out = new Uint8Array(28 + ct.length);
out.set(salt, 0); out.set(iv, 16); out.set(ct, 28);
writeFileSync(new URL('./data.enc', import.meta.url), out);
console.log(`Wrote data.enc (${out.length.toLocaleString()} bytes). Commit and push it.`);

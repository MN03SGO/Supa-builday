// Vercel publishes only these frontend assets and the public project configuration.
import { mkdir, copyFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const origin = (process.env.SUPABASE_URL || '').replace(/\/+$/, '');
const key = process.env.SUPABASE_PUBLISHABLE_KEY || '';
if (!/^https:\/\/[a-z0-9-]+\.supabase\.co$/i.test(origin)) {
  throw new Error('SUPABASE_URL must be an HTTPS hosted Supabase project origin');
}
let publicKey = /^sb_publishable_[A-Za-z0-9_-]+$/.test(key);
if (!publicKey && key.split('.').length === 3) {
  try {
    const payload = JSON.parse(Buffer.from(key.split('.')[1], 'base64url').toString('utf8'));
    publicKey = payload.role === 'anon';
  } catch {
    publicKey = false;
  }
}
if (!publicKey) throw new Error('SUPABASE_PUBLISHABLE_KEY must be a publishable or legacy anon key');
const out = 'dist';
await mkdir(out, { recursive: true });
for (const name of ['index.html', 'app.css', 'app.js']) {
  await copyFile(join('cybermirror', 'web', 'static', name), join(out, name));
}
await writeFile(join(out, 'config.json'), JSON.stringify({ url: origin, key }) + '\n');
console.log('CyberMirror frontend built successfully.');

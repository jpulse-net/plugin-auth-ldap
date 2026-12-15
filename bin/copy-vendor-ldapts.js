/**
 * @name            jPulse Framework / Plugins / Auth-LDAP / Bin / Copy Vendor LDAPts
 * @tagline         Copy a pinned LDAPts build into webapp/vendor/ldapts
 * @description     Downloads the npm tarball, checks dist.integrity, and writes index.mjs, LICENSE, and VERSION
 * @file            plugins/auth-ldap/bin/copy-vendor-ldapts.js
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           40%, Cursor 3.21, Grok 4.7
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const VERSION = '9.0.0';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dest = path.join(root, 'webapp/vendor/ldapts');

const meta = JSON.parse(execFileSync('npm', ['view', `ldapts@${VERSION}`, 'dist', '--json'], { encoding: 'utf8' }));
const response = await fetch(meta.tarball);
if (!response.ok) {
    throw new Error(`download failed: ${response.status}`);
}
const bytes = Buffer.from(await response.arrayBuffer());
const actual = 'sha512-' + crypto.createHash('sha512').update(bytes).digest('base64');
if (actual !== meta.integrity) {
    throw new Error(`integrity mismatch: expected ${meta.integrity}, got ${actual}`);
}

const tmp = fs.mkdtempSync(path.join(root, '.vendor-ldapts-'));
try {
    fs.writeFileSync(path.join(tmp, 'ldapts.tgz'), bytes);
    execFileSync('tar', ['-xzf', path.join(tmp, 'ldapts.tgz'), '-C', tmp]);
    fs.mkdirSync(dest, { recursive: true });
    fs.copyFileSync(path.join(tmp, 'package/dist/index.mjs'), path.join(dest, 'index.mjs'));
    fs.copyFileSync(path.join(tmp, 'package/LICENSE'), path.join(dest, 'LICENSE'));
    fs.writeFileSync(path.join(dest, 'VERSION'), `${VERSION}\n${meta.integrity}\n`);
} finally {
    fs.rmSync(tmp, { recursive: true, force: true });
}

console.log(`vendored ldapts ${VERSION} -> ${dest}`);

// EOF plugins/auth-ldap/bin/copy-vendor-ldapts.js

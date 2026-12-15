# jPulse Framework / Plugins / Auth-LDAP / README v1.0.1

LDAP and Active Directory login for jPulse. People sign in on the normal username and password form. The directory decides whether that login is still allowed.

`ldapts` is vendored under `webapp/vendor/ldapts`. `package.json` has no runtime dependencies, so installing the plugin does not need a registry for the library.

Requires jPulse `>=2.0.11`.

Configuration, presets, TLS, and break-glass are in [docs/README.md](docs/README.md).

Refresh the vendored library with `node bin/copy-vendor-ldapts.js` (pinned to ldapts 9.0.0).

## Plugin releases

- **1.0.1, W-293, 2026-12-14 - License: canonical BUSL 1.1**: The plugin ships its own LICENSE file with the verbatim MariaDB Business Source License 1.1 text, a per-plugin Licensed Work parameter, Change Date 2030-01-01 converting to AGPL v3.0 (per version, with the canonical 4-year backstop), and the usage-reporting addendum as additional terms. `package.json` carries SPDX `BUSL-1.1`; `@license` source headers updated. No product change.
- **1.0.0, W-262, 2026-10-07 - Initial release**: LDAP and Active Directory login on the normal username and password form. OpenLDAP and Active Directory presets, service-account or anonymous search, then bind as the found DN. LDAPS or StartTLS, several server URLs, stable-id linking (`entryUUID` / `objectGUID`), link-existing and JIT create, profile sync, and a per-username failure throttle. A linked account's password is owned by the directory. `ldapts` 9.0.0 is vendored. Requires jPulse >= 2.0.11. Checked against ldap.forumsys.com for JIT, link-existing, name fallback, throttle, managed-password panels, break-glass, MFA, and admins-only local login. Active Directory, LDAPS, and an air-gapped install were not exercised.

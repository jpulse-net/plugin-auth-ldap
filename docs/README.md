# jPulse Framework / Plugins / Auth-LDAP / User Documentation v1.0.1

People type their LDAP or Active Directory username and password on the normal jPulse login form. A user who is disabled or removed in the directory can no longer sign in, including with an old jPulse password.

The plugin does nothing until a server URL and a search base are saved.

## Presets

| | Active Directory | OpenLDAP |
|---|---|---|
| Sign-in name | `sAMAccountName`, UPN, `DOMAIN\user`, or mail | `uid` or mail |
| Stable id | `objectGUID` | `entryUUID` |
| Disabled check | `userAccountControl` | none |

Blank attribute fields use the preset. Custom starts from the OpenLDAP values; fill in every field you need to change.

The jPulse username is taken from the login attribute once, when the account is linked or created: lowercase, accents removed, other characters outside letters, digits, `.`, `_`, and `-` turned into a single hyphen. `John Smith` becomes `john-smith`. Later renames in the directory do not rename the jPulse user. Test connection shows the name to use when pre-creating an account.

## TLS

Use `ldaps://` (port 636, or 3269 for an AD Global Catalog). `ldap://` is refused unless StartTLS is on, or you explicitly allow insecure LDAP. Insecure LDAP sends passwords in clear text and is for a lab only. Certificate verification stays on unless you are testing a self-signed certificate. Paste a CA PEM when the directory certificate is signed by a private CA.

Several URLs, comma-separated, are tried in order when the connection itself fails. A wrong password does not move to the next server.

## Who may sign in

The search filter is the gate. It must contain `{{username}}`, which is escaped before it is sent.

Active Directory, one group:

```
(&(sAMAccountName={{username}})(memberOf=CN=jpulse-users,OU=Groups,DC=corp,DC=example,DC=com))
```

Nested groups:

```
(&(sAMAccountName={{username}})(memberOf:1.2.840.113556.1.4.1941:=CN=jpulse-users,OU=Groups,DC=corp,DC=example,DC=com))
```

OpenLDAP only honors `memberOf` when that overlay is enabled on the server.

## Accounts

| Site | Signup | Local login | Linking |
|---|---|---|---|
| Directory only | off | admins only | Create the jPulse account on first login |
| Accounts already exist | off | admins only | Link an existing account. There is no admin create-user screen; the jPulse username must already be the normalized directory name |
| Moving local accounts over | off, then restrict local login once people have signed in | open, then admins only | Link an existing account, by username |
| Public site, staff from the directory | on | open | Link an existing account. Username linking stays off while signup is open; staff link by a verified email |

New accounts get the roles you select. Admin roles are removed. Linking replaces the local password with one nobody knows and marks the password as managed by this plugin. Self-service password change, admin password set, and password reset no longer apply to that account.

An unlinked local admin keeps the login and is not sent to the directory, unless you allow linking admin accounts. Give break-glass admins a username and email that are not directory identities (`admin`, `breakglass`).

## Test connection

Save the config first. The button can take a username and an optional password. It reports the URL and TLS mode, the service bind, the entry it found, the jPulse username, and which account a login would use. It does not create or link anyone, and it does not show a password.

A warning means an unlinked local admin would take that username, or username linking is off because signup is open.

## When login fails

The person signing in sees a generic message. The log line `ldapAuth.onAuthBeforeLogin` has the row, the identifier, the DN, the URL, and the elapsed time. Passwords are not logged.

| What happened | What they see |
|---|---|
| Wrong password, unknown user, disabled, or removed | Invalid username or password |
| Directory cannot be reached, and the account is already linked | The company directory cannot be reached |
| Directory password is correct, but no jPulse account can be linked | Not set up for this site |
| Directory password is expired or must be changed (Active Directory) | Change the directory password, then sign in again |
| Too many failures for that username | Too many login attempts |

Failed passwords are counted per username before the directory's own lockout. Set the limit below the directory lockout threshold. Without Redis the counter does not block anyone.

## Break-glass

Keep one local admin who is not linked to the directory.

1. Set local login to admins only, so directory users still use this plugin and only that admin uses a local password.
2. If the directory is down, open `/auth/login.shtml?localFallback=1`.
3. If that admin was linked by mistake, local login keeps failing until `passwordManagedBy` is cleared. In `mongosh`:

```javascript
db.users.updateOne(
  { username: "admin" },
  { $set: { passwordManagedBy: "" } }
)
```

Then sign in with `?localFallback=1` and set a new password. Leave `passwordManagedBy` empty.

## Plugin releases

- **1.0.1, W-293, 2026-12-14 - License: canonical BUSL 1.1**: The plugin ships its own LICENSE file with the verbatim MariaDB Business Source License 1.1 text, a per-plugin Licensed Work parameter, Change Date 2030-01-01 converting to AGPL v3.0 (per version, with the canonical 4-year backstop), and the usage-reporting addendum as additional terms. `package.json` carries SPDX `BUSL-1.1`; `@license` source headers updated. No product change.
- **1.0.0, 2026-10-07 - Initial release**: Sign in with an LDAP or Active Directory username and password on the normal login form. Presets fill in the search filter and attribute mapping. The directory decides who may still sign in. Linked accounts cannot set a local password. Requires jPulse >= 2.0.11. Checked against a public OpenLDAP server for first login, linking an existing account, throttle, the managed-password panels, break-glass, MFA, and admins-only local login. Active Directory and LDAPS were not exercised.

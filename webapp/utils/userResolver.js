/**
 * @name            jPulse Framework / Plugins / Auth-LDAP / WebApp / Utils / User Resolver
 * @tagline         Link or create the jPulse user for a directory entry
 * @description     Username and verified-email linking, JIT creation, and profile sync
 * @file            plugins/auth-ldap/webapp/utils/userResolver.js
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           70%, Cursor 3.21, Grok 4.7
 */

import crypto from 'node:crypto';

import { directoryNames, normalizeUsername } from './directoryPresets.js';

export { normalizeUsername };

function deps() {
    return {
        UserModel: global.UserModel,
        ConfigModel: global.ConfigModel,
        LogController: global.LogController,
        appConfig: global.appConfig
    };
}

function idOf(user) {
    if (!user || user._id == null) {
        return '';
    }
    return String(user._id);
}

function adminRoleSet() {
    const roles = deps().ConfigModel?.getEffectiveAdminRoles?.() || ['admin', 'root'];
    return new Set(roles);
}

export function userHasAdminRole(user) {
    const roles = Array.isArray(user?.roles) ? user.roles : [];
    const admin = adminRoleSet();
    return roles.some((role) => admin.has(role));
}

export function sanitizeJitRoles(roles) {
    const admin = adminRoleSet();
    const cleaned = (Array.isArray(roles) ? roles : [])
        .map((role) => String(role))
        .filter((role) => role && !admin.has(role));
    return cleaned.length ? cleaned : ['user'];
}

function signupDisabled() {
    return deps().appConfig?.controller?.user?.disableSignup === true;
}

export function usernameLinkingEnabled(config) {
    if (config.linkByUsername === 'never') {
        return false;
    }
    if (config.linkByUsername === 'always') {
        return true;
    }
    return signupDisabled();
}

function acceptable(user, entryId, config) {
    if (!user) {
        return false;
    }
    if (!config.linkAdminAccounts && userHasAdminRole(user)) {
        return false;
    }
    const existing = user.ldap?.id || '';
    if (existing && existing !== entryId) {
        return false;
    }
    return true;
}

function stripSecret(user) {
    if (!user || typeof user !== 'object') {
        return user;
    }
    const copy = { ...user };
    delete copy.passwordHash;
    delete copy.password;
    return copy;
}

function ldapBlock(entry, createdVia, previous) {
    const now = new Date();
    return {
        id: entry.id,
        dn: entry.dn,
        username: entry.login,
        createdVia: previous?.createdVia || createdVia,
        linkedAt: previous?.linkedAt || now,
        lastLoginAt: now,
        managedNote: ''
    };
}

async function findByUsername(username) {
    const users = await deps().UserModel.find({ username }, { limit: 2 });
    return users[0] || null;
}

async function findByEmail(email) {
    return deps().UserModel.find({ email }, { limit: 5 });
}

async function findByDirectoryId(entryId) {
    if (!entryId) {
        return null;
    }
    const users = await deps().UserModel.find({ 'ldap.id': entryId }, { limit: 2 });
    return users[0] || null;
}

function randomPassword() {
    return crypto.randomBytes(32).toString('base64url');
}

async function writeLink(user, entry, createdVia, req) {
    const model = deps().UserModel;
    const block = ldapBlock(entry, createdVia, user.ldap);
    const updated = await model.updateById(idOf(user), {
        password: randomPassword(),
        hasLocalPassword: false,
        passwordManagedBy: 'auth-ldap',
        ldap: block
    });
    await model.invalidatePasswordReset(idOf(user));
    deps().LogController?.logInfo?.(req || null, 'ldapAuth.userResolver',
        `success: linked ${user.username} to directory entry ${entry.dn}`);
    return stripSecret(updated || { ...user, ldap: block, passwordManagedBy: 'auth-ldap', hasLocalPassword: false });
}

async function pickUsername(base) {
    const model = deps().UserModel;
    const candidates = [base];
    for (let suffix = 2; suffix <= 6; suffix += 1) {
        candidates.push(`${base}-${suffix}`);
    }
    for (const candidate of candidates) {
        const existing = await model.find({ username: candidate }, { limit: 1 });
        if (!existing.length) {
            return { username: candidate, suffixed: candidate !== base };
        }
    }
    return null;
}

/**
 * @param {object} args
 * @param {object} args.entry - Mapped directory entry
 * @param {object} args.config
 * @param {boolean} [args.dryRun]
 * @param {object} [args.req]
 * @returns {Promise<object>}
 */
export async function resolveAccount({ entry, config, dryRun = false, req = null }) {
    const baseName = normalizeUsername(entry.login);
    const linkingOn = usernameLinkingEnabled(config);
    let byUsername = null;
    if (linkingOn && baseName) {
        const found = await findByUsername(baseName);
        if (acceptable(found, entry.id, config)) {
            byUsername = found;
        }
    }
    let byEmail = null;
    let emailAmbiguous = false;
    if (entry.email) {
        const matches = await findByEmail(entry.email);
        const verified = matches.filter((user) => user.emailVerified !== false);
        if (verified.length > 1) {
            emailAmbiguous = true;
        } else if (verified.length === 1 && acceptable(verified[0], entry.id, config)) {
            byEmail = verified[0];
        }
    }
    if (emailAmbiguous || (byUsername && byEmail && idOf(byUsername) !== idOf(byEmail))) {
        return {
            user: null,
            reason: 'username and email point at different accounts',
            rule: 'ambiguous',
            warning: null,
            skippedUsernameLink: !linkingOn
        };
    }
    const match = byUsername || byEmail;
    if (match) {
        const rule = byUsername ? 'username' : 'email';
        if (dryRun) {
            return {
                user: stripSecret(match),
                rule,
                action: 'link',
                username: match.username,
                warning: null,
                skippedUsernameLink: !linkingOn
            };
        }
        const user = await writeLink(match, entry, 'link', req);
        return { user, rule, action: 'link', username: user.username, warning: null, skippedUsernameLink: !linkingOn };
    }
    if (config.linkingStrategy !== 'jit-create') {
        return {
            user: null,
            reason: 'no jPulse account matches this directory entry',
            rule: 'not-provisioned',
            warning: null,
            skippedUsernameLink: !linkingOn
        };
    }
    if (!baseName) {
        return {
            user: null,
            reason: 'login attribute is empty after username normalization',
            rule: 'not-provisioned',
            warning: null,
            skippedUsernameLink: !linkingOn
        };
    }
    if (!entry.email) {
        deps().LogController?.logError?.(req || null, 'ldapAuth.userResolver',
            `error: directory entry ${entry.dn} has no ${config.emailAttribute}`);
        return {
            user: null,
            reason: `directory entry has no ${config.emailAttribute}`,
            rule: 'not-provisioned',
            warning: null,
            skippedUsernameLink: !linkingOn
        };
    }
    const picked = await pickUsername(baseName);
    if (!picked) {
        return {
            user: null,
            reason: 'jPulse username and suffixes -2 through -6 are taken',
            rule: 'not-provisioned',
            warning: null,
            skippedUsernameLink: !linkingOn
        };
    }
    const names = directoryNames(entry, picked.username);
    const preview = {
        username: picked.username,
        email: entry.email,
        roles: sanitizeJitRoles(config.jitDefaultRoles),
        status: config.jitDefaultStatus,
        profile: names
    };
    if (dryRun) {
        return {
            user: preview,
            rule: 'jit',
            action: 'jit',
            username: picked.username,
            warning: picked.suffixed ? `username taken, JIT would create ${picked.username}` : null,
            skippedUsernameLink: !linkingOn
        };
    }
    if (picked.suffixed) {
        deps().LogController?.logWarning?.(req || null, 'ldapAuth.userResolver',
            `warning: username ${baseName} is taken, created ${picked.username}`);
    }
    try {
        const created = await deps().UserModel.create({
            username: picked.username,
            email: entry.email,
            emailVerified: true,
            password: randomPassword(),
            hasLocalPassword: false,
            passwordManagedBy: 'auth-ldap',
            profile: { firstName: names.firstName, lastName: names.lastName },
            roles: sanitizeJitRoles(config.jitDefaultRoles),
            status: config.jitDefaultStatus,
            ldap: ldapBlock(entry, 'jit', null)
        });
        return {
            user: stripSecret(created),
            rule: 'jit',
            action: 'jit',
            username: picked.username,
            warning: null,
            skippedUsernameLink: !linkingOn
        };
    } catch (error) {
        if (String(error.message || '').includes('Email address already registered')) {
            const again = await findByEmail(entry.email);
            const verified = again.filter((user) => user.emailVerified !== false && acceptable(user, entry.id, config));
            if (verified.length === 1) {
                const user = await writeLink(verified[0], entry, 'link', req);
                return { user, rule: 'email', action: 'link', username: user.username, warning: null, skippedUsernameLink: !linkingOn };
            }
        }
        if (String(error.message || '').includes('Username already exists')) {
            return {
                user: null,
                reason: 'username was created by a concurrent login',
                rule: 'not-provisioned',
                warning: null,
                skippedUsernameLink: !linkingOn
            };
        }
        throw error;
    }
}

/**
 * Refresh name and email from the directory. An email owned by someone else is left unchanged.
 * @param {object} user
 * @param {object} entry
 * @param {object} config
 * @param {object|null} req
 * @returns {Promise<object>}
 */
export async function syncProfile(user, entry, config, req) {
    const model = deps().UserModel;
    const current = await model.findById(idOf(user));
    const base = current || user;
    const names = directoryNames(entry, base.username || normalizeUsername(entry.login));
    const profile = { ...(base.profile || {}) };
    let changed = false;
    if (entry.firstName || entry.lastName || entry.displayName) {
        if (names.firstName && names.firstName !== profile.firstName) {
            profile.firstName = names.firstName;
            changed = true;
        }
        if (names.lastName && names.lastName !== profile.lastName) {
            profile.lastName = names.lastName;
            changed = true;
        }
    }
    const update = {};
    if (changed) {
        update.profile = profile;
    }
    if (config.syncProfileOnLogin !== false && entry.email && entry.email !== String(base.email || '').toLowerCase()) {
        const owners = await findByEmail(entry.email);
        const other = owners.filter((owner) => idOf(owner) !== idOf(base));
        if (other.length) {
            deps().LogController?.logWarning?.(req || null, 'ldapAuth.userResolver',
                `warning: directory email ${entry.email} belongs to another user, kept ${base.email}`);
        } else {
            update.email = entry.email;
            update.emailVerified = true;
        }
    }
    const block = ldapBlock(entry, base.ldap?.createdVia || 'link', base.ldap);
    update.ldap = block;
    update.passwordManagedBy = 'auth-ldap';
    update.hasLocalPassword = false;
    const updated = await model.updateById(idOf(base), update);
    return stripSecret(updated || { ...base, ...update });
}

export async function findUserByDirectoryId(entryId) {
    return findByDirectoryId(entryId);
}

// EOF plugins/auth-ldap/webapp/utils/userResolver.js

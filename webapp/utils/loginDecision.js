/**
 * @name            jPulse Framework / Plugins / Auth-LDAP / WebApp / Utils / Login Decision
 * @tagline         Pure outcome table for a directory login attempt
 * @description     First matching row wins. The controller gathers the facts; this function does not touch the network.
 * @file            plugins/auth-ldap/webapp/utils/loginDecision.js
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           70%, Cursor 3.21, Grok 4.7
 */

export const DENY = {
    invalid: {
        code: 'INVALID_CREDENTIALS',
        status: 401,
        messageKey: 'controller.auth.invalidCredentials'
    },
    unavailable: {
        code: 'AUTH_PROVIDER_UNAVAILABLE',
        status: 503,
        messageKey: 'plugin.authLdap.error.unavailable'
    },
    notProvisioned: {
        code: 'ACCOUNT_NOT_PROVISIONED',
        status: 403,
        messageKey: 'plugin.authLdap.error.notProvisioned'
    },
    passwordExpired: {
        code: 'DIRECTORY_PASSWORD_EXPIRED',
        status: 403,
        messageKey: 'plugin.authLdap.error.passwordExpired'
    }
};

export function rateLimitedDeny(retryAfterSeconds) {
    return {
        code: 'RATE_LIMITED',
        status: 429,
        messageKey: 'controller.auth.rateLimited',
        retryAfter: retryAfterSeconds
    };
}

function deny(row, denyBody, log, extra) {
    return { result: 'deny', row, deny: denyBody, log, ...(extra || {}) };
}

function aside(row, log, extra) {
    return { result: 'aside', row, log, ...(extra || {}) };
}

/**
 * @param {object} facts
 * @param {boolean} facts.emptyPassword
 * @param {'linked'|'unlinked'|'none'} facts.localClass
 * @param {boolean} facts.localIsAdmin
 * @param {boolean} facts.linkAdminAccounts
 * @param {boolean} facts.throttled
 * @param {number} [facts.retryAfter]
 * @param {boolean} facts.directoryError
 * @param {number} facts.entryCount
 * @param {boolean} facts.disabled
 * @param {'ok'|'invalid'|'expired'|null} facts.bindResult
 * @param {object|null} facts.idMatchUser
 * @param {string} [facts.localId]
 * @param {string} [facts.entryId]
 * @param {object|null} [facts.resolution] - omitted while the controller still has to resolve row 10
 * @returns {{ result: 'user'|'deny'|'aside'|'resolve', row: number, log: string, deny?: object, user?: object, countFailure?: boolean }}
 */
export function decideLogin(facts) {
    const local = facts.localClass || 'none';

    if (facts.emptyPassword) {
        return deny(0, DENY.invalid, 'empty password rejected before bind');
    }
    if (local === 'unlinked' && facts.localIsAdmin && !facts.linkAdminAccounts) {
        return aside(1, 'unlinked admin, directory not contacted');
    }
    if (facts.throttled) {
        return deny(2, rateLimitedDeny(facts.retryAfter || 0), 'throttle exceeded');
    }
    if (facts.directoryError) {
        if (local === 'unlinked') {
            return aside(3, 'directory unavailable, unlinked steps aside');
        }
        return deny(3, DENY.unavailable, 'directory unavailable');
    }
    const count = Number(facts.entryCount) || 0;
    if (count === 0) {
        if (local === 'linked') {
            return deny(4, DENY.invalid, 'offboarded: no directory entry');
        }
        return aside(4, 'no directory entry');
    }
    if (count > 1) {
        if (local === 'unlinked') {
            return aside(5, 'filter matched more than one entry, unlinked steps aside');
        }
        return deny(5, DENY.invalid, 'filter matched more than one entry');
    }
    if (facts.disabled) {
        if (local === 'unlinked') {
            return aside(6, 'disabled in directory, unlinked steps aside');
        }
        return deny(6, DENY.invalid, 'disabled in directory');
    }
    if (facts.bindResult === 'invalid' || facts.bindResult === 'expired') {
        const body = facts.bindResult === 'expired' ? DENY.passwordExpired : DENY.invalid;
        const log = facts.bindResult === 'expired' ? 'directory password expired' : 'user bind failed';
        if (local === 'unlinked') {
            return aside(7, 'user bind failed, unlinked steps aside', { countFailure: true });
        }
        return deny(7, body, log, { countFailure: true });
    }
    if (facts.bindResult !== 'ok') {
        if (local === 'unlinked') {
            return aside(3, 'directory bind did not finish, unlinked steps aside');
        }
        return deny(3, DENY.unavailable, 'directory bind did not finish');
    }
    if (facts.idMatchUser) {
        return { result: 'user', row: 8, user: facts.idMatchUser, log: 'matched stable id' };
    }
    if (local === 'linked' && facts.entryId && facts.localId !== facts.entryId) {
        return deny(9, DENY.invalid, 'directory identity changed');
    }
    if (!facts.resolution) {
        return { result: 'resolve', row: 10, log: 'resolve account' };
    }
    if (facts.resolution.user) {
        return { result: 'user', row: 11, user: facts.resolution.user, log: 'resolved' };
    }
    return deny(10, DENY.notProvisioned, facts.resolution.reason || 'account not provisioned');
}

// EOF plugins/auth-ldap/webapp/utils/loginDecision.js

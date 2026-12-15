/**
 * @name            jPulse Framework / Plugins / Auth-LDAP / WebApp / Tests / Unit / Utils / Login Decision
 * @file            plugins/auth-ldap/webapp/tests/unit/utils/login-decision.test.js
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           70%, Cursor 3.21, Grok 4.7
 */

import { decideLogin } from '../../../utils/loginDecision.js';

function facts(overrides) {
    return {
        emptyPassword: false,
        localClass: 'none',
        localIsAdmin: false,
        linkAdminAccounts: false,
        throttled: false,
        retryAfter: 0,
        directoryError: false,
        entryCount: 1,
        disabled: false,
        bindResult: 'ok',
        idMatchUser: null,
        localId: '',
        entryId: 'guid-1',
        resolution: { user: { username: 'jsmith' } },
        ...overrides
    };
}

describe('login decision table', () => {
    test('row 0 rejects an empty password before any other row', () => {
        expect(decideLogin(facts({ emptyPassword: true, localClass: 'unlinked' })).row).toBe(0);
    });

    test('row 1 steps aside for an unlinked admin and does not require a directory result', () => {
        const decision = decideLogin(facts({
            localClass: 'unlinked',
            localIsAdmin: true,
            directoryError: true
        }));
        expect(decision).toMatchObject({ result: 'aside', row: 1 });
    });

    test('row 1 does not apply when linking admin accounts is allowed', () => {
        const decision = decideLogin(facts({
            localClass: 'unlinked',
            localIsAdmin: true,
            linkAdminAccounts: true,
            throttled: true
        }));
        expect(decision.row).toBe(2);
    });

    test.each(['linked', 'unlinked', 'none'])('row 2 denies %s when throttled', (localClass) => {
        const decision = decideLogin(facts({ localClass, throttled: true, retryAfter: 30 }));
        expect(decision.result).toBe('deny');
        expect(decision.row).toBe(2);
        expect(decision.deny).toMatchObject({ code: 'RATE_LIMITED', status: 429, retryAfter: 30 });
    });

    test('row 3 steps aside only for an unlinked account', () => {
        expect(decideLogin(facts({ localClass: 'unlinked', directoryError: true })).result).toBe('aside');
        expect(decideLogin(facts({ localClass: 'linked', directoryError: true })).deny.code).toBe('AUTH_PROVIDER_UNAVAILABLE');
        expect(decideLogin(facts({ localClass: 'none', directoryError: true })).deny.status).toBe(503);
    });

    test('row 4 denies a linked account that disappeared and steps aside otherwise', () => {
        expect(decideLogin(facts({ localClass: 'linked', entryCount: 0, bindResult: null })).log).toMatch(/offboarded/);
        expect(decideLogin(facts({ localClass: 'unlinked', entryCount: 0, bindResult: null })).result).toBe('aside');
        expect(decideLogin(facts({ localClass: 'none', entryCount: 0, bindResult: null })).result).toBe('aside');
    });

    test('row 5 denies multiple matches except for an unlinked account', () => {
        expect(decideLogin(facts({ localClass: 'none', entryCount: 2, bindResult: null })).log).toMatch(/more than one/);
        expect(decideLogin(facts({ localClass: 'linked', entryCount: 2, bindResult: null })).result).toBe('deny');
        expect(decideLogin(facts({ localClass: 'unlinked', entryCount: 2, bindResult: null })).result).toBe('aside');
    });

    test('row 6 denies a disabled directory account except for an unlinked local account', () => {
        expect(decideLogin(facts({ localClass: 'linked', disabled: true, bindResult: null })).log).toMatch(/disabled/);
        expect(decideLogin(facts({ localClass: 'none', disabled: true, bindResult: null })).result).toBe('deny');
        expect(decideLogin(facts({ localClass: 'unlinked', disabled: true, bindResult: null })).result).toBe('aside');
    });

    test('row 7 counts a failure and steps aside only when unlinked', () => {
        const unlinked = decideLogin(facts({ localClass: 'unlinked', bindResult: 'invalid', resolution: null }));
        expect(unlinked).toMatchObject({ result: 'aside', row: 7, countFailure: true });
        const linked = decideLogin(facts({ localClass: 'linked', bindResult: 'invalid', resolution: null }));
        expect(linked.deny.code).toBe('INVALID_CREDENTIALS');
        expect(linked.countFailure).toBe(true);
        const expired = decideLogin(facts({ localClass: 'none', bindResult: 'expired', resolution: null }));
        expect(expired.deny.code).toBe('DIRECTORY_PASSWORD_EXPIRED');
        expect(expired.deny.status).toBe(403);
    });

    test('row 8 returns the user found by stable id even when the typed name is someone else', () => {
        const canonical = { username: 'other' };
        const decision = decideLogin(facts({
            localClass: 'unlinked',
            idMatchUser: canonical,
            resolution: null
        }));
        expect(decision).toMatchObject({ result: 'user', row: 8, user: canonical });
    });

    test('row 9 denies a linked account whose directory id changed', () => {
        const decision = decideLogin(facts({
            localClass: 'linked',
            localId: 'old-guid',
            entryId: 'new-guid',
            resolution: null
        }));
        expect(decision).toMatchObject({ result: 'deny', row: 9 });
        expect(decision.log).toMatch(/identity changed/);
    });

    test('row 10 asks the controller to resolve, then denies when resolution fails', () => {
        expect(decideLogin(facts({ resolution: null })).result).toBe('resolve');
        const denied = decideLogin(facts({ resolution: { user: null, reason: 'no jPulse account' } }));
        expect(denied.deny.code).toBe('ACCOUNT_NOT_PROVISIONED');
        expect(denied.row).toBe(10);
    });

    test('row 11 returns the resolved user', () => {
        const decision = decideLogin(facts({ resolution: { user: { username: 'jsmith' } } }));
        expect(decision).toMatchObject({ result: 'user', row: 11 });
    });
});

// EOF plugins/auth-ldap/webapp/tests/unit/utils/login-decision.test.js

/**
 * @name            jPulse Framework / Plugins / Auth-LDAP / WebApp / Tests / Unit / Utils / User Resolver
 * @file            plugins/auth-ldap/webapp/tests/unit/utils/user-resolver.test.js
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           70%, Cursor 3.21, Grok 4.7
 */

import { normalizeUsername, resolveAccount, sanitizeJitRoles, syncProfile } from '../../../utils/userResolver.js';

function entry(overrides) {
    return {
        dn: 'cn=JSmith,dc=example,dc=com',
        login: 'JSmith',
        id: 'guid-1',
        idFormat: 'guid',
        email: 'jsmith@example.com',
        firstName: 'John',
        lastName: 'Smith',
        displayName: 'John Smith',
        disabled: false,
        ...overrides
    };
}

function baseConfig(overrides) {
    return {
        linkByUsername: 'when-signup-disabled',
        linkingStrategy: 'link-existing',
        linkAdminAccounts: false,
        emailAttribute: 'mail',
        jitDefaultRoles: ['user', 'admin'],
        jitDefaultStatus: 'pending',
        syncProfileOnLogin: true,
        ...overrides
    };
}

function install(initial, signupDisabled = true) {
    const store = initial.map((user) => ({ ...user }));
    global.LogController = {
        logInfo: jest.fn(),
        logWarning: jest.fn(),
        logError: jest.fn()
    };
    global.ConfigModel = {
        getEffectiveAdminRoles: () => ['admin', 'root'],
        getEffectiveRoles: () => ['user', 'admin', 'root']
    };
    global.appConfig = { controller: { user: { disableSignup: signupDisabled } } };
    global.UserModel = {
        find: jest.fn(async (filter, options = {}) => {
            const limit = options.limit || 100;
            return store.filter((user) => {
                if (filter.username) {
                    return user.username === filter.username;
                }
                if (filter.email) {
                    return user.email === filter.email;
                }
                if (filter['ldap.id']) {
                    return user.ldap?.id === filter['ldap.id'];
                }
                return false;
            }).slice(0, limit).map((user) => {
                const copy = { ...user };
                delete copy.passwordHash;
                return copy;
            });
        }),
        findById: jest.fn(async (id) => store.find((user) => String(user._id) === String(id)) || null),
        create: jest.fn(async (data) => {
            if (store.some((user) => user.username === data.username)) {
                throw new Error('Username already exists');
            }
            if (store.some((user) => user.email === data.email)) {
                throw new Error('Email address already registered');
            }
            const created = { ...data, _id: `id-${data.username}` };
            delete created.password;
            store.push(created);
            return { ...created };
        }),
        updateById: jest.fn(async (id, data) => {
            const user = store.find((item) => String(item._id) === String(id));
            Object.assign(user, data);
            delete user.password;
            return { ...user, passwordHash: 'hashed' };
        }),
        invalidatePasswordReset: jest.fn(async () => {})
    };
    return store;
}

describe('user resolver', () => {
    test('normalizeUsername examples', () => {
        expect(normalizeUsername('José.García')).toBe('jose.garcia');
        expect(normalizeUsername('John Smith')).toBe('john-smith');
        expect(normalizeUsername('***')).toBe('');
    });

    test('sanitizeJitRoles strips admin-equivalent roles', () => {
        global.ConfigModel = { getEffectiveAdminRoles: () => ['admin', 'root'] };
        expect(sanitizeJitRoles(['user', 'admin', 'root'])).toEqual(['user']);
        expect(sanitizeJitRoles(['admin'])).toEqual(['user']);
    });

    test('links by username only while signup is disabled', async () => {
        install([{ _id: '1', username: 'jsmith', email: 'other@example.com', emailVerified: true, roles: ['user'] }], true);
        const linked = await resolveAccount({ entry: entry(), config: baseConfig() });
        expect(linked.rule).toBe('username');
        expect(global.UserModel.updateById).toHaveBeenCalledWith('1', expect.objectContaining({
            passwordManagedBy: 'auth-ldap',
            hasLocalPassword: false
        }));
        expect(global.UserModel.invalidatePasswordReset).toHaveBeenCalledWith('1');
        expect(linked.user.passwordHash).toBeUndefined();

        install([{ _id: '1', username: 'jsmith', email: 'other@example.com', emailVerified: true, roles: ['user'] }], false);
        const skipped = await resolveAccount({ entry: entry(), config: baseConfig() });
        expect(skipped.rule).toBe('not-provisioned');
        expect(skipped.skippedUsernameLink).toBe(true);
    });

    test('always links by username with signup open, never does not', async () => {
        install([{ _id: '1', username: 'jsmith', email: 'other@example.com', emailVerified: true, roles: ['user'] }], false);
        const always = await resolveAccount({
            entry: entry(),
            config: baseConfig({ linkByUsername: 'always' })
        });
        expect(always.rule).toBe('username');

        install([{ _id: '1', username: 'jsmith', email: 'jsmith@example.com', emailVerified: false, roles: ['user'] }], true);
        const never = await resolveAccount({
            entry: entry({ email: 'nobody@example.com' }),
            config: baseConfig({ linkByUsername: 'never' })
        });
        expect(never.rule).toBe('not-provisioned');
    });

    test('links a verified email, skips unverified, and refuses two matches', async () => {
        install([{ _id: '2', username: 'local', email: 'jsmith@example.com', emailVerified: true, roles: ['user'] }]);
        const linked = await resolveAccount({ entry: entry({ login: 'Other' }), config: baseConfig() });
        expect(linked.rule).toBe('email');

        install([{ _id: '2', username: 'local', email: 'jsmith@example.com', emailVerified: false, roles: ['user'] }]);
        const skipped = await resolveAccount({ entry: entry({ login: 'Other' }), config: baseConfig() });
        expect(skipped.rule).toBe('not-provisioned');

        install([
            { _id: '2', username: 'a', email: 'jsmith@example.com', emailVerified: true, roles: ['user'] },
            { _id: '3', username: 'b', email: 'jsmith@example.com', emailVerified: true, roles: ['user'] }
        ]);
        const ambiguous = await resolveAccount({ entry: entry({ login: 'Other' }), config: baseConfig() });
        expect(ambiguous.rule).toBe('ambiguous');
    });

    test('skips admin accounts unless linkAdminAccounts is on, and does not relink a different id', async () => {
        install([{ _id: '1', username: 'jsmith', email: 'jsmith@example.com', emailVerified: true, roles: ['admin'] }]);
        const skipped = await resolveAccount({ entry: entry(), config: baseConfig() });
        expect(skipped.rule).toBe('not-provisioned');

        install([{ _id: '1', username: 'jsmith', email: 'jsmith@example.com', emailVerified: true, roles: ['admin'] }]);
        const allowed = await resolveAccount({
            entry: entry(),
            config: baseConfig({ linkAdminAccounts: true })
        });
        expect(allowed.rule).toBe('username');

        install([{
            _id: '1',
            username: 'jsmith',
            email: 'jsmith@example.com',
            emailVerified: true,
            roles: ['user'],
            ldap: { id: 'other-guid' },
            passwordManagedBy: 'auth-ldap'
        }]);
        const relink = await resolveAccount({ entry: entry(), config: baseConfig() });
        expect(relink.rule).toBe('not-provisioned');
    });

    test('JIT maps fields, suffixes a taken username, and retries a duplicate email as a link', async () => {
        install([]);
        const created = await resolveAccount({
            entry: entry({ firstName: '', lastName: '', displayName: 'John Smith' }),
            config: baseConfig({ linkingStrategy: 'jit-create' })
        });
        expect(created.rule).toBe('jit');
        expect(created.user).toMatchObject({
            username: 'jsmith',
            email: 'jsmith@example.com',
            emailVerified: true,
            hasLocalPassword: false,
            passwordManagedBy: 'auth-ldap',
            roles: ['user'],
            status: 'pending',
            profile: { firstName: 'John', lastName: 'Smith' }
        });
        expect(created.user.ldap.createdVia).toBe('jit');
        expect(created.user.password).toBeUndefined();

        install([{ _id: '9', username: 'jsmith', email: 'admin@example.com', emailVerified: true, roles: ['admin'] }]);
        const suffixed = await resolveAccount({
            entry: entry(),
            config: baseConfig({ linkingStrategy: 'jit-create' })
        });
        expect(suffixed.user.username).toBe('jsmith-2');
        expect(global.LogController.logWarning).toHaveBeenCalled();

        const raceStore = install([]);
        let emailLookups = 0;
        global.UserModel.find = jest.fn(async (filter) => {
            if (filter.email) {
                emailLookups += 1;
                if (emailLookups === 1) {
                    return [];
                }
                return [{ _id: '4', username: 'local', email: 'jsmith@example.com', emailVerified: true, roles: ['user'] }];
            }
            return [];
        });
        global.UserModel.create = jest.fn(async () => {
            throw new Error('Email address already registered');
        });
        raceStore.push({ _id: '4', username: 'local', email: 'jsmith@example.com', emailVerified: true, roles: ['user'] });
        const raced = await resolveAccount({
            entry: entry({ login: 'BrandNew' }),
            config: baseConfig({ linkingStrategy: 'jit-create', linkByUsername: 'never' })
        });
        expect(raced.rule).toBe('email');
        expect(global.UserModel.create).toHaveBeenCalled();
    });

    test('JIT without a mail attribute is not provisioned', async () => {
        install([]);
        const missing = await resolveAccount({
            entry: entry({ email: '' }),
            config: baseConfig({ linkingStrategy: 'jit-create' })
        });
        expect(missing.reason).toMatch(/mail/);
        expect(global.LogController.logError).toHaveBeenCalled();
    });

    test('profile sync keeps an email that belongs to someone else', async () => {
        const store = install([
            { _id: '1', username: 'jsmith', email: 'old@example.com', emailVerified: true, roles: ['user'], profile: { firstName: 'Old', lastName: 'Name' }, ldap: { id: 'guid-1', createdVia: 'link' } },
            { _id: '2', username: 'other', email: 'new@example.com', emailVerified: true, roles: ['user'] }
        ]);
        const updated = await syncProfile(store[0], entry({ email: 'new@example.com', firstName: 'Jane' }), baseConfig(), null);
        expect(updated.email).toBe('old@example.com');
        expect(updated.profile.firstName).toBe('Jane');
        expect(global.LogController.logWarning).toHaveBeenCalled();
    });
});

// EOF plugins/auth-ldap/webapp/tests/unit/utils/user-resolver.test.js

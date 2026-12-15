/**
 * @name            jPulse Framework / Plugins / Auth-LDAP / WebApp / Tests / Unit / Controller / LDAP Auth Controller
 * @file            plugins/auth-ldap/webapp/tests/unit/controller/ldap-auth.test.js
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           70%, Cursor 3.21, Grok 4.7
 */

jest.mock('../../../utils/ldapClient.js', () => {
    class LdapUnavailableError extends Error {
        constructor(message) {
            super(message || 'directory unavailable');
            this.name = 'LdapUnavailableError';
        }
    }
    class LdapCredentialsError extends Error {
        constructor(message, subCode) {
            super(message || 'invalid credentials');
            this.name = 'LdapCredentialsError';
            this.subCode = subCode || null;
            this.expired = subCode === '532' || subCode === '773';
        }
    }
    return {
        LdapUnavailableError,
        LdapCredentialsError,
        buildSearchFilter: jest.fn(async (template, username) => template.split('{{username}}').join(username)),
        connectAndSearch: jest.fn(),
        bindAsUser: jest.fn()
    };
});

import { encryptSecret, decryptSecret } from '../../../../../../webapp/utils/crypto-secrets.js';
import LdapAuthController from '../../../controller/ldapAuth.js';
import { connectAndSearch, bindAsUser, LdapUnavailableError } from '../../../utils/ldapClient.js';

const SECRET_PREFIX = 'enc:v1:';

function res() {
    return {
        statusCode: 200,
        body: null,
        status(code) {
            this.statusCode = code;
            return this;
        },
        json(body) {
            this.body = body;
            return this;
        }
    };
}

describe('ldap auth controller', () => {
    beforeEach(() => {
        global.LogController = {
            logRequest: jest.fn(),
            logInfo: jest.fn(),
            logError: jest.fn(),
            logWarning: jest.fn()
        };
        global.UserModel = {
            find: jest.fn(async () => []),
            findById: jest.fn(async () => null),
            updateById: jest.fn(async (_id, data) => data),
            invalidatePasswordReset: jest.fn(),
            extendSchema: jest.fn()
        };
        global.PluginModel = {
            getByName: jest.fn(async () => ({ config: {} }))
        };
        global.ConfigModel = {
            getEffectiveAdminRoles: () => ['admin', 'root'],
            getEffectiveRoles: () => ['user', 'admin', 'root']
        };
        global.RedisManager = {
            cacheGet: jest.fn(async () => null),
            cacheCheckRateLimit: jest.fn(async () => ({ allowed: true, count: 1, retryAfter: 0 })),
            cacheDel: jest.fn(async () => true)
        };
        global.appConfig = {
            controller: { user: { disableSignup: true } },
            security: { sessionSecret: 'unit-test-secret' }
        };
        global.i18n = { translate: jest.fn((_req, key) => key) };
        connectAndSearch.mockReset();
        bindAsUser.mockReset();
    });

    test('registers the three auth hooks and the admin routes', () => {
        expect(LdapAuthController.hooks).toMatchObject({
            onAuthBeforeLogin: { priority: 50 },
            onAuthGetLoginProviders: { priority: 100 },
            onPluginConfigBeforeSave: { priority: 100 }
        });
        expect(LdapAuthController.routes.map((route) => route.path)).toEqual([
            '/api/1/auth-ldap/admin/test',
            '/api/1/auth-ldap/admin/roles'
        ]);
    });

    test('does nothing when the directory is not configured', async () => {
        const context = { req: {}, identifier: 'einstein', password: 'password' };
        const result = await LdapAuthController.onAuthBeforeLogin(context);
        expect(result.deny).toBeUndefined();
        expect(result.skipPasswordCheck).toBeUndefined();
        expect(connectAndSearch).not.toHaveBeenCalled();
        const providers = await LdapAuthController.onAuthGetLoginProviders({ req: {}, providers: [] });
        expect(providers.providers).toEqual([]);
    });

    test('a directory outage denies a new user and steps aside for an unlinked local user', async () => {
        global.PluginModel.getByName.mockResolvedValue({
            config: { urls: 'ldaps://ldap.example.com', searchBase: 'dc=example,dc=com', preset: 'openldap' }
        });
        connectAndSearch.mockRejectedValue(new LdapUnavailableError('down'));
        const fresh = await LdapAuthController.onAuthBeforeLogin({
            req: {},
            identifier: 'einstein',
            password: 'password'
        });
        expect(fresh.deny).toMatchObject({
            code: 'AUTH_PROVIDER_UNAVAILABLE',
            status: 503,
            messageKey: 'plugin.authLdap.error.unavailable'
        });

        global.UserModel.find.mockResolvedValueOnce([
            { _id: '1', username: 'einstein', roles: ['user'], email: 'e@example.com' }
        ]);
        const local = await LdapAuthController.onAuthBeforeLogin({
            req: {},
            identifier: 'einstein',
            password: 'password'
        });
        expect(local.deny).toBeUndefined();
        expect(local.skipPasswordCheck).toBeUndefined();
    });

    test('an unlinked admin is not sent to the directory', async () => {
        global.PluginModel.getByName.mockResolvedValue({
            config: { urls: 'ldaps://ldap.example.com', searchBase: 'dc=example,dc=com', preset: 'openldap' }
        });
        global.UserModel.find.mockResolvedValue([
            { _id: '1', username: 'jsmith', roles: ['admin'], email: 'a@example.com' }
        ]);
        const context = await LdapAuthController.onAuthBeforeLogin({
            req: {},
            identifier: 'CORP\\JSmith',
            password: 'password'
        });
        expect(context.deny).toBeUndefined();
        expect(connectAndSearch).not.toHaveBeenCalled();
    });

    test('config save encrypts a new bind password and leaves an encrypted value alone', async () => {
        const context = {
            req: {},
            configData: {
                urls: 'ldaps://ldap.example.com',
                searchBase: 'dc=example,dc=com',
                preset: 'openldap',
                bindPassword: 'plain-secret'
            }
        };
        await LdapAuthController.onPluginConfigBeforeSave(context);
        expect(context.configData.bindPassword.startsWith(SECRET_PREFIX)).toBe(true);
        const payload = context.configData.bindPassword.slice(SECRET_PREFIX.length);
        expect(decryptSecret(payload, 'auth-ldap-bind')).toBe('plain-secret');

        const again = SECRET_PREFIX + encryptSecret('plain-secret', 'auth-ldap-bind');
        const second = {
            req: {},
            configData: {
                urls: 'ldaps://ldap.example.com',
                searchBase: 'dc=example,dc=com',
                bindPassword: again
            }
        };
        await LdapAuthController.onPluginConfigBeforeSave(second);
        expect(second.configData.bindPassword).toBe(again);
    });

    test('config save rejects ldap without StartTLS or the insecure switch', async () => {
        await expect(LdapAuthController.onPluginConfigBeforeSave({
            req: {},
            configData: { urls: 'ldap://ldap.example.com', searchBase: 'dc=example,dc=com' }
        })).rejects.toThrow(/allow insecure/);
    });

    test('the test endpoint never returns the password or the bind password', async () => {
        global.PluginModel.getByName.mockResolvedValue({
            config: {
                urls: 'ldaps://ldap.example.com',
                searchBase: 'dc=example,dc=com',
                preset: 'openldap',
                bindDn: 'cn=svc,dc=example,dc=com',
                bindPassword: SECRET_PREFIX + encryptSecret('bind-secret', 'auth-ldap-bind')
            }
        });
        connectAndSearch.mockResolvedValue({
            url: 'ldaps://ldap.example.com',
            tlsMode: 'ldaps',
            certificate: null,
            entries: [{
                dn: 'uid=einstein,dc=example,dc=com',
                login: 'einstein',
                id: 'uuid-1',
                idFormat: 'string',
                email: 'einstein@ldap.forumsys.com',
                firstName: '',
                lastName: 'Einstein',
                displayName: 'Albert Einstein',
                disabled: false
            }]
        });
        bindAsUser.mockResolvedValue({ ok: true });
        const response = res();
        await LdapAuthController.apiAdminTest({
            body: { username: 'einstein', password: 'password' },
            originalUrl: '/api/1/auth-ldap/admin/test',
            session: { user: { isAuthenticated: true, roles: ['admin'] } }
        }, response);
        const encoded = JSON.stringify(response.body);
        expect(encoded).not.toContain('password');
        expect(encoded).not.toContain('bind-secret');
        expect(response.body.data.steps.map((step) => step.step)).toEqual([
            'connect', 'serviceBind', 'search', 'userBind', 'resolution'
        ]);
        expect(response.body.data.steps.find((step) => step.step === 'search').detail).toContain('jPulse username: einstein');
    });

    test('role options omit admin roles', async () => {
        const response = res();
        await LdapAuthController.apiAdminRoles({
            originalUrl: '/api/1/auth-ldap/admin/roles',
            session: { user: { isAuthenticated: true, roles: ['admin'] } }
        }, response);
        expect(response.body.data).toEqual([{ value: 'user', label: 'user' }]);
    });
});

// EOF plugins/auth-ldap/webapp/tests/unit/controller/ldap-auth.test.js

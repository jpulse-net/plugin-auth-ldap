/**
 * @name            jPulse Framework / Plugins / Auth-LDAP / WebApp / Tests / Unit / Utils / LDAP Client
 * @file            plugins/auth-ldap/webapp/tests/unit/utils/ldap-client.test.js
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           70%, Cursor 3.21, Grok 4.7
 */

import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import {
    bindAsUser,
    buildSearchFilter,
    connectAndSearch,
    escapeFilterValue,
    formatObjectGuid,
    LdapCredentialsError,
    mapEntry,
    parseAdSubCode,
    readStableId,
    setLdaptsForTests
} from '../../../utils/ldapClient.js';

const Filter = {
    escape(input) {
        return `esc:${input}`;
    }
};

class InvalidCredentialsError extends Error {
    constructor(message) {
        super(message);
        this.name = 'InvalidCredentialsError';
    }
}

function config(overrides) {
    return {
        urls: 'ldaps://dc1.example.com:636,ldaps://dc2.example.com:636',
        startTls: false,
        verifyCertificate: true,
        caCertificate: '',
        bindDn: 'cn=svc,dc=example,dc=com',
        bindPassword: 'svc-secret',
        connectTimeoutMs: 5000,
        timeoutMs: 5000,
        searchBase: 'dc=example,dc=com',
        searchFilter: '(uid={{username}})',
        loginAttribute: 'uid',
        idAttribute: 'entryUUID',
        idAttributeFormat: 'string',
        emailAttribute: 'mail',
        firstNameAttribute: 'givenName',
        lastNameAttribute: 'sn',
        displayNameAttribute: 'cn',
        disabledCheck: 'none',
        ...overrides
    };
}

describe('ldap client', () => {
    beforeEach(() => {
        class FakeClient {
            constructor(options) {
                this.options = options;
                this.socket = null;
            }
            async startTLS(options) {
                this.tlsOptions = options;
                this.startedTls = true;
            }
            async bind(dn, password) {
                this.bindArgs = { dn, password };
                if (this.options.url.includes('dc1') && FakeClient.failFirst) {
                    const error = new Error('connect ECONNREFUSED');
                    error.code = 'ECONNREFUSED';
                    throw error;
                }
                if (FakeClient.bindError) {
                    throw FakeClient.bindError;
                }
            }
            async search() {
                if (FakeClient.searchError) {
                    throw FakeClient.searchError;
                }
                return { searchEntries: FakeClient.entries || [] };
            }
            async unbind() {
                this.unbound = true;
            }
        }
        FakeClient.failFirst = false;
        FakeClient.bindError = null;
        FakeClient.searchError = null;
        FakeClient.entries = [];
        setLdaptsForTests({
            Client: FakeClient,
            Filter,
            InvalidCredentialsError
        });
    });

    afterEach(() => {
        setLdaptsForTests(null);
    });

    test('connection failure on the first URL uses the second', async () => {
        const made = [];
        setLdaptsForTests({
            Filter,
            Client: class {
                constructor(options) {
                    this.options = options;
                    made.push(this);
                }
                async startTLS() {}
                async bind() {
                    if (this.options.url.startsWith('ldaps://dc1')) {
                        const error = new Error('connect ECONNREFUSED');
                        error.code = 'ECONNREFUSED';
                        throw error;
                    }
                }
                async search() {
                    return { searchEntries: [{ dn: 'uid=einstein,dc=example,dc=com', uid: 'einstein', entryUUID: 'abc', mail: 'einstein@ldap.forumsys.com' }] };
                }
                async unbind() {
                    this.unbound = true;
                }
            }
        });
        const result = await connectAndSearch(config(), '(uid=einstein)');
        expect(result.url).toBe('ldaps://dc2.example.com:636');
        expect(result.entries[0].login).toBe('einstein');
        expect(made.every((client) => client.unbound)).toBe(true);
    });

    test('StartTLS runs before the service bind and is not applied as constructor TLS', async () => {
        const order = [];
        setLdaptsForTests({
            Filter,
            Client: class {
                constructor(options) {
                    this.options = options;
                }
                async startTLS(options) {
                    order.push('startTLS');
                    this.tlsMin = options.minVersion;
                }
                async bind() {
                    order.push('bind');
                }
                async search() {
                    order.push('search');
                    return { searchEntries: [] };
                }
                async unbind() {}
            }
        });
        await connectAndSearch(config({
            urls: 'ldap://ldap.example.com:389',
            startTls: true
        }), '(uid=einstein)');
        expect(order).toEqual(['startTLS', 'bind', 'search']);
    });

    test('a timeout becomes unavailable', async () => {
        setLdaptsForTests({
            Filter,
            Client: class {
                constructor() {}
                async bind() {
                    const error = new Error('operation timeout');
                    error.code = 'ETIMEDOUT';
                    throw error;
                }
                async unbind() {}
            }
        });
        await expect(connectAndSearch(config({ urls: 'ldaps://dc1.example.com' }), '(uid=a)')).rejects.toMatchObject({
            name: 'LdapUnavailableError'
        });
    });

    test('AD sub-codes and password-expired mapping', async () => {
        expect(parseAdSubCode('comment: AcceptSecurityContext error, data 52e, v3839')).toBe('52e');
        expect(parseAdSubCode('data 532')).toBe('532');
        expect(parseAdSubCode('data 773')).toBe('773');
        expect(parseAdSubCode('no sub code')).toBeNull();
        setLdaptsForTests({
            Filter,
            InvalidCredentialsError,
            Client: class {
                constructor() {}
                async bind() {
                    throw new InvalidCredentialsError('data 532');
                }
                async unbind() {}
            }
        });
        await expect(bindAsUser(config({ urls: 'ldaps://dc1.example.com' }), 'ldaps://dc1.example.com', 'cn=user', 'pw'))
            .rejects.toBeInstanceOf(LdapCredentialsError);
        try {
            await bindAsUser(config({ urls: 'ldaps://dc1.example.com' }), 'ldaps://dc1.example.com', 'cn=user', 'pw');
        } catch (error) {
            expect(error.subCode).toBe('532');
            expect(error.expired).toBe(true);
        }
    });

    test('objectGUID formatting keeps bytes that are not valid UTF-8 distinct', () => {
        const bytes = Buffer.from('7856341234127856123456789abcdef0', 'hex');
        expect(formatObjectGuid(bytes)).toBe('12345678-1234-5678-1234-56789abcdef0');
        const messy = Buffer.from('ffffffffffffffffffffffffffffffff', 'hex');
        const formatted = formatObjectGuid(messy);
        expect(formatted).toBe('ffffffff-ffff-ffff-ffff-ffffffffffff');
        expect(messy.toString('utf8')).toContain('\uFFFD');
        expect(formatted).not.toContain('\uFFFD');
        expect(formatObjectGuid(Buffer.from('aa', 'hex'))).toBeNull();
    });

    test('idAttributeFormat auto, string, guid, and hex', () => {
        const guid = Buffer.from('7856341234127856123456789abcdef0', 'hex');
        expect(readStableId('550e8400-e29b-41d4-a716-446655440000', 'entryUUID', 'auto')).toEqual({
            format: 'string',
            id: '550e8400-e29b-41d4-a716-446655440000'
        });
        expect(readStableId(guid, 'objectGUID', 'auto').format).toBe('guid');
        expect(readStableId(guid, 'objectGUID', 'auto').id).toBe('12345678-1234-5678-1234-56789abcdef0');
        expect(readStableId(guid, 'entryUUID', 'string').id).toBeNull();
        expect(readStableId(guid, 'GUID', 'hex').id).toBe('7856341234127856123456789abcdef0');
    });

    test('a requested attribute ldapts returns as an empty array is blank', () => {
        const mapped = mapEntry({
            dn: 'uid=newton,dc=example,dc=com',
            uid: 'newton',
            givenName: [],
            sn: 'Newton',
            cn: 'Isaac Newton',
            mail: 'newton@ldap.forumsys.com'
        }, config({}));
        expect(mapped.firstName).toBe('');
        expect(mapped.lastName).toBe('Newton');
        expect(mapped.displayName).toBe('Isaac Newton');
    });

    test('filter escaping uses ldapts Filter.escape for star, parens, backslash, and NUL', async () => {
        const href = pathToFileURL(path.resolve(process.cwd(), 'plugins/auth-ldap/webapp/vendor/ldapts/index.mjs')).href;
        const script = `
            import { Filter } from ${JSON.stringify(href)};
            const samples = ['a*b', 'a(b)c', 'a\\\\b', 'a\\u0000b'];
            process.stdout.write(JSON.stringify(samples.map((sample) => Filter.escape(sample))));
        `;
        const escaped = JSON.parse(execFileSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8' }));
        expect(escaped).toEqual(['a\\2ab', 'a\\28b\\29c', 'a\\5cb', 'a\\00b']);
        setLdaptsForTests({
            Filter: { escape: (value) => `esc:${value}` },
            Client: class { constructor() {} }
        });
        expect(await escapeFilterValue('a*b')).toBe('esc:a*b');
        expect(await buildSearchFilter('(uid={{username}})', 'a*b')).toBe('(uid=esc:a*b)');
    });
});

// EOF plugins/auth-ldap/webapp/tests/unit/utils/ldap-client.test.js

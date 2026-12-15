/**
 * @name            jPulse Framework / Plugins / Auth-LDAP / WebApp / Tests / Integration / LDAP Server
 * @description     Runs only when LDAP_TEST_URL, LDAP_TEST_BIND_DN, LDAP_TEST_BIND_PASSWORD,
 *                  LDAP_TEST_BASE, LDAP_TEST_USER, and LDAP_TEST_PASSWORD are set.
 * @file            plugins/auth-ldap/webapp/tests/integration/ldap-server.test.js
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           70%, Cursor 3.21, Grok 4.7
 */

import { bindAsUser, connectAndSearch, LdapCredentialsError } from '../../utils/ldapClient.js';
import { buildSearchFilter } from '../../utils/ldapClient.js';

const keys = [
    'LDAP_TEST_URL',
    'LDAP_TEST_BIND_DN',
    'LDAP_TEST_BIND_PASSWORD',
    'LDAP_TEST_BASE',
    'LDAP_TEST_USER',
    'LDAP_TEST_PASSWORD'
];
const ready = keys.every((key) => process.env[key]);
const suite = ready ? describe : describe.skip;

suite('ldap server', () => {
    function config() {
        const url = process.env.LDAP_TEST_URL;
        return {
            urls: url,
            startTls: process.env.LDAP_TEST_STARTTLS === '1',
            allowInsecure: url.startsWith('ldap:'),
            verifyCertificate: process.env.LDAP_TEST_INSECURE_TLS !== '1',
            caCertificate: '',
            bindDn: process.env.LDAP_TEST_BIND_DN,
            bindPassword: process.env.LDAP_TEST_BIND_PASSWORD,
            connectTimeoutMs: 5000,
            timeoutMs: 5000,
            searchBase: process.env.LDAP_TEST_BASE,
            loginAttribute: 'uid',
            idAttribute: 'entryUUID',
            idAttributeFormat: 'string',
            emailAttribute: 'mail',
            firstNameAttribute: 'givenName',
            lastNameAttribute: 'sn',
            displayNameAttribute: 'cn',
            disabledCheck: 'none'
        };
    }

    test('searches and binds the test user, and rejects a wrong password and an unknown user', async () => {
        const directory = config();
        const filter = await buildSearchFilter('(uid={{username}})', process.env.LDAP_TEST_USER);
        const found = await connectAndSearch(directory, filter);
        expect(found.entries.length).toBe(1);
        await expect(bindAsUser(directory, found.url, found.entries[0].dn, process.env.LDAP_TEST_PASSWORD)).resolves.toEqual({ ok: true });
        await expect(bindAsUser(directory, found.url, found.entries[0].dn, 'wrong-password')).rejects.toBeInstanceOf(LdapCredentialsError);
        const missing = await connectAndSearch(directory, await buildSearchFilter('(uid={{username}})', 'no-such-auth-ldap-user'));
        expect(missing.entries.length).toBe(0);
    });
});

// EOF plugins/auth-ldap/webapp/tests/integration/ldap-server.test.js

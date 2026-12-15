/**
 * @name            jPulse Framework / Plugins / Auth-LDAP / WebApp / Tests / Unit / Utils / Directory Presets
 * @file            plugins/auth-ldap/webapp/tests/unit/utils/directory-presets.test.js
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           70%, Cursor 3.21, Grok 4.7
 */

import {
    assertConfigValid,
    directoryNames,
    normalizeIdentifier,
    normalizeUsername,
    resolveConfig
} from '../../../utils/directoryPresets.js';

describe('directory presets', () => {
    test('active directory is the default and blank fields use the preset', () => {
        const config = resolveConfig({});
        expect(config.preset).toBe('active-directory');
        expect(config.loginAttribute).toBe('sAMAccountName');
        expect(config.idAttribute).toBe('objectGUID');
        expect(config.searchFilter).toContain('userPrincipalName={{username}}');
        expect(config.identifierNormalization).toBe('ad');
        expect(config.disabledCheck).toBe('userAccountControl');
        expect(config.ready).toBe(false);
        expect(config.loginLabel).toBe('Company account');
        expect(config.verifyCertificate).toBe(true);
        expect(config.syncProfileOnLogin).toBe(true);
    });

    test('an explicit attribute wins over the preset', () => {
        const config = resolveConfig({ preset: 'openldap', loginAttribute: 'employeeNumber' });
        expect(config.loginAttribute).toBe('employeeNumber');
        expect(config.idAttribute).toBe('entryUUID');
        expect(config.identifierNormalization).toBe('trim');
        expect(config.disabledCheck).toBe('none');
    });

    test('ready requires a URL and a search base', () => {
        expect(resolveConfig({ urls: 'ldaps://ldap.example.com', searchBase: 'dc=example,dc=com' }).ready).toBe(true);
        expect(resolveConfig({ urls: 'ldaps://ldap.example.com' }).ready).toBe(false);
    });

    test('identifier normalization trims and strips a DOMAIN prefix for AD', () => {
        expect(normalizeIdentifier('  CORP\\JSmith  ', 'ad')).toBe('JSmith');
        expect(normalizeIdentifier('  einstein  ', 'trim')).toBe('einstein');
    });

    test('normalizeUsername matches the documented examples and an empty result', () => {
        expect(normalizeUsername('JSmith')).toBe('jsmith');
        expect(normalizeUsername('j.smith')).toBe('j.smith');
        expect(normalizeUsername('José.García')).toBe('jose.garcia');
        expect(normalizeUsername('John Smith')).toBe('john-smith');
        expect(normalizeUsername("o'brien")).toBe('o-brien');
        expect(normalizeUsername('---')).toBe('');
        expect(normalizeUsername('  John   Smith  ')).toBe('john-smith');
    });

    test('a missing givenName is filled from the display name', () => {
        expect(directoryNames({
            firstName: '',
            lastName: 'Newton',
            displayName: 'Isaac Newton'
        }, 'newton')).toEqual({ firstName: 'Isaac', lastName: 'Newton' });
    });

    test('save validation rejects a clear-text ldap URL, a filter without the placeholder, and a half config', () => {
        expect(() => assertConfigValid({
            urls: 'ldap://ldap.example.com',
            searchBase: 'dc=example,dc=com'
        })).toThrow(/allow insecure/);
        expect(() => assertConfigValid({
            urls: 'ldaps://ldap.example.com',
            searchBase: 'dc=example,dc=com',
            searchFilter: '(uid=someone)'
        })).toThrow(/\{\{username\}\}/);
        expect(() => assertConfigValid({
            urls: 'ldaps://ldap.example.com',
            searchBase: 'dc=example,dc=com',
            searchFilter: '(uid={{username}}'
        })).toThrow(/parentheses/);
        expect(() => assertConfigValid({ urls: 'ldaps://ldap.example.com' })).toThrow(/both/);
        expect(() => assertConfigValid({})).not.toThrow();
    });
});

// EOF plugins/auth-ldap/webapp/tests/unit/utils/directory-presets.test.js

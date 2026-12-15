/**
 * @name            jPulse Framework / Plugins / Auth-LDAP / WebApp / Utils / Directory Presets
 * @tagline         OpenLDAP and Active Directory defaults, username and identifier normalization
 * @description     Preset attribute maps and the pure helpers the login path and admin validation share
 * @file            plugins/auth-ldap/webapp/utils/directoryPresets.js
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           70%, Cursor 3.21, Grok 4.7
 */

const OPENLDAP_FILTER = '(|(uid={{username}})(mail={{username}}))';
const AD_FILTER = '(&(objectCategory=person)(objectClass=user)(|(sAMAccountName={{username}})(userPrincipalName={{username}})(mail={{username}})))';

const OPENLDAP = {
    searchFilter: OPENLDAP_FILTER,
    loginAttribute: 'uid',
    idAttribute: 'entryUUID',
    idAttributeFormat: 'string',
    emailAttribute: 'mail',
    firstNameAttribute: 'givenName',
    lastNameAttribute: 'sn',
    displayNameAttribute: 'cn',
    identifierNormalization: 'trim',
    disabledCheck: 'none'
};

const ACTIVE_DIRECTORY = {
    searchFilter: AD_FILTER,
    loginAttribute: 'sAMAccountName',
    idAttribute: 'objectGUID',
    idAttributeFormat: 'guid',
    emailAttribute: 'mail',
    firstNameAttribute: 'givenName',
    lastNameAttribute: 'sn',
    displayNameAttribute: 'displayName',
    identifierNormalization: 'ad',
    disabledCheck: 'userAccountControl'
};

export const PRESETS = {
    openldap: OPENLDAP,
    'active-directory': ACTIVE_DIRECTORY,
    custom: { ...OPENLDAP }
};

const ATTRIBUTE_FIELDS = [
    'searchFilter',
    'loginAttribute',
    'idAttribute',
    'emailAttribute',
    'firstNameAttribute',
    'lastNameAttribute',
    'displayNameAttribute'
];

const ID_FORMATS = ['auto', 'string', 'guid', 'hex'];
const LINKING = ['link-existing', 'jit-create'];
const LINK_BY_USERNAME = ['when-signup-disabled', 'always', 'never'];
const STATUSES = ['active', 'pending'];

function blank(value) {
    return value === undefined || value === null || String(value).trim() === '';
}

function presetOf(name) {
    return PRESETS[name] || PRESETS['active-directory'];
}

/**
 * Unicode NFKD, drop combining marks, lowercase, collapse characters outside
 * [a-z0-9_.-] into a single hyphen, trim hyphens. Empty when nothing remains.
 * @param {*} value
 * @returns {string}
 */
export function normalizeUsername(value) {
    const source = String(value ?? '');
    const stripped = source.normalize('NFKD').replace(/\p{M}+/gu, '');
    return stripped
        .toLowerCase()
        .replace(/[^a-z0-9_.-]+/g, '-')
        .replace(/^-+|-+$/g, '');
}

/**
 * Trim, and for Active Directory strip a DOMAIN\ prefix.
 * @param {*} identifier
 * @param {string} normalization - 'trim' or 'ad'
 * @returns {string}
 */
export function normalizeIdentifier(identifier, normalization) {
    let value = String(identifier ?? '').trim();
    if (normalization === 'ad') {
        const slash = value.lastIndexOf('\\');
        if (slash >= 0) {
            value = value.slice(slash + 1).trim();
        }
    }
    return value;
}

export function parseUrls(urls) {
    return String(urls || '')
        .split(',')
        .map((part) => part.trim())
        .filter(Boolean);
}

export function parenthesesBalanced(filter) {
    let depth = 0;
    for (const char of String(filter || '')) {
        if (char === '(') {
            depth += 1;
        } else if (char === ')') {
            depth -= 1;
            if (depth < 0) {
                return false;
            }
        }
    }
    return depth === 0;
}

function numberOr(value, fallback) {
    if (blank(value)) {
        return fallback;
    }
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : fallback;
}

/**
 * Fill blank attribute fields from the selected preset. Missing booleans take
 * the documented defaults. `ready` is true only when a URL and a search base are set.
 * @param {object} raw
 * @returns {object}
 */
export function resolveConfig(raw) {
    const source = raw && typeof raw === 'object' ? raw : {};
    const presetName = PRESETS[source.preset] ? source.preset : 'active-directory';
    const preset = presetOf(presetName);
    const resolved = {
        preset: presetName,
        urls: String(source.urls || '').trim(),
        startTls: source.startTls === true,
        allowInsecure: source.allowInsecure === true,
        verifyCertificate: source.verifyCertificate !== false,
        caCertificate: String(source.caCertificate || ''),
        bindDn: String(source.bindDn || '').trim(),
        bindPassword: source.bindPassword == null ? '' : String(source.bindPassword),
        connectTimeoutMs: numberOr(source.connectTimeoutMs, 5000),
        timeoutMs: numberOr(source.timeoutMs, 5000),
        searchBase: String(source.searchBase || '').trim(),
        idAttributeFormat: blank(source.idAttributeFormat) ? 'auto' : String(source.idAttributeFormat),
        loginLabel: blank(source.loginLabel) ? 'Company account' : String(source.loginLabel).trim(),
        linkingStrategy: blank(source.linkingStrategy) ? 'link-existing' : String(source.linkingStrategy),
        linkByUsername: blank(source.linkByUsername) ? 'when-signup-disabled' : String(source.linkByUsername),
        jitDefaultRoles: Array.isArray(source.jitDefaultRoles) && source.jitDefaultRoles.length
            ? source.jitDefaultRoles.map((role) => String(role))
            : ['user'],
        jitDefaultStatus: blank(source.jitDefaultStatus) ? 'active' : String(source.jitDefaultStatus),
        syncProfileOnLogin: source.syncProfileOnLogin !== false,
        linkAdminAccounts: source.linkAdminAccounts === true,
        maxFailedAttempts: numberOr(source.maxFailedAttempts, 5),
        failureWindowMinutes: numberOr(source.failureWindowMinutes, 15),
        identifierNormalization: preset.identifierNormalization,
        disabledCheck: preset.disabledCheck
    };
    for (const field of ATTRIBUTE_FIELDS) {
        resolved[field] = blank(source[field]) ? preset[field] : String(source[field]).trim();
    }
    resolved.ready = resolved.urls.length > 0 && resolved.searchBase.length > 0;
    return resolved;
}

function assertTimeout(name, value) {
    if (!Number.isInteger(value) || value < 1000 || value > 60000) {
        throw new Error(`${name} must be between 1000 and 60000 milliseconds.`);
    }
}

/**
 * Throw a readable message when a save would persist an unusable directory config.
 * An empty URL and search base is allowed: the plugin stays inert until both are set.
 * @param {object} raw - Submitted config, before encryption
 */
export function assertConfigValid(raw) {
    const resolved = resolveConfig(raw);
    const urls = parseUrls(resolved.urls);
    if ((urls.length > 0) !== (resolved.searchBase.length > 0)) {
        throw new Error('Set both the directory URL and the search base, or leave both empty.');
    }
    for (const url of urls) {
        let parsed;
        try {
            parsed = new URL(url);
        } catch {
            throw new Error(`Directory URL is not valid: ${url}`);
        }
        if (parsed.protocol !== 'ldap:' && parsed.protocol !== 'ldaps:') {
            throw new Error(`Directory URL must start with ldap:// or ldaps://: ${url}`);
        }
        if (parsed.protocol === 'ldap:' && !resolved.startTls && !resolved.allowInsecure) {
            throw new Error('ldap:// without StartTLS needs "allow insecure". Passwords would cross the network in clear text.');
        }
    }
    if (!resolved.searchFilter.includes('{{username}}')) {
        throw new Error('The search filter must contain {{username}}.');
    }
    if (!parenthesesBalanced(resolved.searchFilter)) {
        throw new Error('The search filter has unbalanced parentheses.');
    }
    if (!ID_FORMATS.includes(resolved.idAttributeFormat)) {
        throw new Error('ID format must be auto, string, guid, or hex.');
    }
    if (!LINKING.includes(resolved.linkingStrategy)) {
        throw new Error('Linking strategy must be link-existing or jit-create.');
    }
    if (!LINK_BY_USERNAME.includes(resolved.linkByUsername)) {
        throw new Error('Username linking must be when-signup-disabled, always, or never.');
    }
    if (!STATUSES.includes(resolved.jitDefaultStatus)) {
        throw new Error('Default status must be active or pending.');
    }
    assertTimeout('Connect timeout', resolved.connectTimeoutMs);
    assertTimeout('Operation timeout', resolved.timeoutMs);
    if (!Number.isInteger(resolved.maxFailedAttempts) || resolved.maxFailedAttempts < 1 || resolved.maxFailedAttempts > 100) {
        throw new Error('Maximum failed attempts must be between 1 and 100.');
    }
    if (!Number.isInteger(resolved.failureWindowMinutes) || resolved.failureWindowMinutes < 1 || resolved.failureWindowMinutes > 1440) {
        throw new Error('Failure window must be between 1 and 1440 minutes.');
    }
}

export function directoryNames(mapped, username) {
    let first = String(mapped.firstName || '').trim();
    let last = String(mapped.lastName || '').trim();
    const display = String(mapped.displayName || '').trim();
    if ((!first || !last) && display) {
        const parts = display.split(/\s+/).filter(Boolean);
        if (!first && parts.length) {
            first = parts[0];
        }
        if (!last && parts.length) {
            last = parts.length > 1 ? parts.slice(1).join(' ') : parts[0];
        }
    }
    if (!first) {
        first = username;
    }
    if (!last) {
        last = username;
    }
    return { firstName: first, lastName: last };
}

// EOF plugins/auth-ldap/webapp/utils/directoryPresets.js

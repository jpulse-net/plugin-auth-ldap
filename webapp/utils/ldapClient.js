/**
 * @name            jPulse Framework / Plugins / Auth-LDAP / WebApp / Utils / LDAP Client
 * @tagline         Connect, search, and bind through the vendored ldapts client
 * @description     Failover, TLS, filter escaping, objectGUID formatting, and AD bind sub-codes
 * @file            plugins/auth-ldap/webapp/utils/ldapClient.js
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           70%, Cursor 3.21, Grok 4.7
 */

import path from 'node:path';
import { pathToFileURL } from 'node:url';

import { parseUrls } from './directoryPresets.js';

let ldaptsModule = null;

export class LdapUnavailableError extends Error {
    constructor(message, cause) {
        super(message || 'directory unavailable');
        this.name = 'LdapUnavailableError';
        this.cause = cause || null;
    }
}

export class LdapCredentialsError extends Error {
    constructor(message, subCode) {
        super(message || 'invalid credentials');
        this.name = 'LdapCredentialsError';
        this.subCode = subCode || null;
        this.expired = subCode === '532' || subCode === '773';
    }
}

/**
 * Tests inject a fake ldapts module. Production loads the vendored bundle by file URL
 * so a test runner does not compile the bundle.
 * @param {object|null} mod
 */
export function setLdaptsForTests(mod) {
    ldaptsModule = mod;
}

export async function loadLdapts() {
    if (ldaptsModule) {
        return ldaptsModule;
    }
    const vendorPath = path.resolve(process.cwd(), 'plugins/auth-ldap/webapp/vendor/ldapts/index.mjs');
    ldaptsModule = await import(pathToFileURL(vendorPath).href);
    return ldaptsModule;
}

export async function escapeFilterValue(value) {
    const { Filter } = await loadLdapts();
    return Filter.escape(String(value));
}

export async function buildSearchFilter(template, username) {
    const escaped = await escapeFilterValue(username);
    return String(template).split('{{username}}').join(escaped);
}

/**
 * AD objectGUID is 16 bytes, mixed endian. The text form matches Get-ADUser ObjectGUID.
 * @param {Buffer} buffer
 * @returns {string|null}
 */
export function formatObjectGuid(buffer) {
    if (!Buffer.isBuffer(buffer) || buffer.length !== 16) {
        return null;
    }
    const hex = buffer.toString('hex');
    const d1 = hex.slice(6, 8) + hex.slice(4, 6) + hex.slice(2, 4) + hex.slice(0, 2);
    const d2 = hex.slice(10, 12) + hex.slice(8, 10);
    const d3 = hex.slice(14, 16) + hex.slice(12, 14);
    const d4 = hex.slice(16, 20);
    const d5 = hex.slice(20, 32);
    return `${d1}-${d2}-${d3}-${d4}-${d5}`;
}

export function effectiveIdFormat(attribute, format) {
    if (format === 'guid' || format === 'hex' || format === 'string') {
        return format;
    }
    return String(attribute || '').toLowerCase() === 'objectguid' ? 'guid' : 'string';
}

export function readStableId(value, attribute, format) {
    const kind = effectiveIdFormat(attribute, format);
    if (value == null || value === '') {
        return { format: kind, id: null };
    }
    const raw = Array.isArray(value) ? value[0] : value;
    if (raw == null || raw === '') {
        return { format: kind, id: null };
    }
    if (kind === 'string') {
        if (Buffer.isBuffer(raw)) {
            return { format: kind, id: null };
        }
        return { format: kind, id: String(raw) };
    }
    const buffer = Buffer.isBuffer(raw) ? raw : null;
    if (!buffer) {
        return { format: kind, id: null };
    }
    if (kind === 'guid') {
        return { format: kind, id: formatObjectGuid(buffer) };
    }
    return { format: kind, id: buffer.toString('hex') };
}

export function parseAdSubCode(message) {
    const match = String(message || '').match(/data\s+([0-9a-f]{3})/i);
    return match ? match[1].toLowerCase() : null;
}

function firstValue(entry, attribute) {
    if (!entry || !attribute) {
        return '';
    }
    const direct = entry[attribute];
    const value = direct !== undefined ? direct : entry[attribute.toLowerCase()];
    if (value == null) {
        return '';
    }
    const raw = Array.isArray(value) ? value.find((item) => item != null && item !== '') : value;
    if (raw == null || raw === '') {
        return '';
    }
    if (Buffer.isBuffer(raw)) {
        return '';
    }
    return String(raw);
}

export function mapEntry(entry, config) {
    const idAttribute = config.idAttribute;
    const idRaw = entry ? (entry[idAttribute] !== undefined ? entry[idAttribute] : entry[idAttribute.toLowerCase()]) : null;
    const stable = readStableId(idRaw, idAttribute, config.idAttributeFormat);
    const uac = firstValue(entry, 'userAccountControl');
    const disabled = config.disabledCheck === 'userAccountControl'
        ? (Number(uac) & 0x2) === 0x2
        : false;
    return {
        dn: entry?.dn ? String(entry.dn) : '',
        login: firstValue(entry, config.loginAttribute),
        id: stable.id,
        idFormat: stable.format,
        email: firstValue(entry, config.emailAttribute).trim().toLowerCase(),
        firstName: firstValue(entry, config.firstNameAttribute),
        lastName: firstValue(entry, config.lastNameAttribute),
        displayName: firstValue(entry, config.displayNameAttribute),
        disabled
    };
}

function tlsOptions(config) {
    const options = {
        minVersion: 'TLSv1.2',
        rejectUnauthorized: config.verifyCertificate !== false
    };
    const ca = String(config.caCertificate || '').trim();
    if (ca) {
        options.ca = ca;
    }
    return options;
}

function isFailoverError(error) {
    if (!error || error instanceof LdapCredentialsError) {
        return false;
    }
    if (error.name === 'InvalidCredentialsError') {
        return false;
    }
    const code = error.code || '';
    if (['ECONNREFUSED', 'ETIMEDOUT', 'ENOTFOUND', 'ECONNRESET', 'EAI_AGAIN', 'EHOSTUNREACH', 'EPROTO'].includes(code)) {
        return true;
    }
    const message = String(error.message || '').toLowerCase();
    return message.includes('timeout')
        || message.includes('certificate')
        || message.includes('tls')
        || message.includes('econnrefused')
        || message.includes('getaddrinfo');
}

function tlsMode(url, config) {
    if (String(url).startsWith('ldaps:')) {
        return 'ldaps';
    }
    if (config.startTls) {
        return 'starttls';
    }
    return 'insecure';
}

function certificateSummary(client) {
    const socket = client?.socket;
    if (!socket || typeof socket.getPeerCertificate !== 'function') {
        return null;
    }
    try {
        const cert = socket.getPeerCertificate();
        if (!cert || !cert.subject) {
            return null;
        }
        const subject = cert.subject.CN || '';
        const issuer = cert.issuer?.CN || '';
        if (!subject && !issuer) {
            return null;
        }
        return { subject, issuer };
    } catch {
        return null;
    }
}

async function openClient(url, config) {
    const { Client } = await loadLdapts();
    const options = {
        url,
        timeout: config.timeoutMs,
        connectTimeout: config.connectTimeoutMs
    };
    if (String(url).startsWith('ldaps:')) {
        options.tlsOptions = tlsOptions(config);
    }
    return new Client(options);
}

async function prepare(client, url, config) {
    if (String(url).startsWith('ldap:') && config.startTls) {
        await client.startTLS(tlsOptions(config));
    }
}

function searchAttributes(config) {
    const names = [
        config.loginAttribute,
        config.idAttribute,
        config.emailAttribute,
        config.firstNameAttribute,
        config.lastNameAttribute,
        config.displayNameAttribute
    ];
    if (config.disabledCheck === 'userAccountControl') {
        names.push('userAccountControl');
    }
    return [...new Set(names.filter(Boolean))];
}

function bufferAttributes(config) {
    const kind = effectiveIdFormat(config.idAttribute, config.idAttributeFormat);
    if (kind === 'string') {
        return [];
    }
    return [config.idAttribute];
}

/**
 * Service connection and search. User bind is a separate client so a failed
 * password can never leave the service connection authenticated as the user.
 * @param {object} config - Resolved config, bind password already decrypted
 * @param {string} filter - Escaped filter
 * @returns {Promise<object>}
 */
export async function connectAndSearch(config, filter) {
    const urls = parseUrls(config.urls);
    if (!urls.length) {
        throw new LdapUnavailableError('no directory URL');
    }
    let lastError = null;
    for (const url of urls) {
        const client = await openClient(url, config);
        try {
            await prepare(client, url, config);
            if (config.bindDn) {
                await client.bind(config.bindDn, config.bindPassword || '');
            }
            const result = await client.search(config.searchBase, {
                scope: 'sub',
                filter,
                sizeLimit: 2,
                attributes: searchAttributes(config),
                explicitBufferAttributes: bufferAttributes(config)
            });
            const entries = Array.isArray(result?.searchEntries) ? result.searchEntries : [];
            return {
                url,
                tlsMode: tlsMode(url, config),
                certificate: certificateSummary(client),
                entries: entries.map((entry) => mapEntry(entry, config))
            };
        } catch (error) {
            if (!isFailoverError(error)) {
                throw new LdapUnavailableError(error.message || 'directory search failed', error);
            }
            lastError = error;
        } finally {
            try {
                await client.unbind();
            } catch {
                // The socket may already be gone after a connection error.
            }
        }
    }
    throw new LdapUnavailableError(lastError?.message || 'directory unavailable', lastError);
}

/**
 * Bind as the DN returned by the search. Never builds a DN from the typed name.
 * @param {object} config
 * @param {string} url - The URL the search succeeded on
 * @param {string} dn
 * @param {string} password
 */
export async function bindAsUser(config, url, dn, password) {
    const client = await openClient(url, config);
    try {
        await prepare(client, url, config);
        await client.bind(dn, password);
        return { ok: true };
    } catch (error) {
        if (isFailoverError(error) && error.name !== 'InvalidCredentialsError') {
            throw new LdapUnavailableError(error.message || 'directory unavailable', error);
        }
        const subCode = parseAdSubCode(error?.message);
        if (error?.name === 'InvalidCredentialsError' || subCode || error instanceof LdapCredentialsError) {
            throw new LdapCredentialsError(error.message, subCode);
        }
        throw new LdapCredentialsError(error?.message || 'invalid credentials', subCode);
    } finally {
        try {
            await client.unbind();
        } catch {
            // Ignore unbind failures after a rejected bind.
        }
    }
}

// EOF plugins/auth-ldap/webapp/utils/ldapClient.js

/**
 * @name            jPulse Framework / Plugins / Auth-LDAP / WebApp / Controller / LDAP Auth
 * @tagline         Directory login, provider label, config save, and test connection
 * @description     onAuthBeforeLogin, credentials provider, encrypted bind password, admin test
 * @file            plugins/auth-ldap/webapp/controller/ldapAuth.js
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           70%, Cursor 3.21, Grok 4.7
 */

import PluginModel from '../../../../webapp/model/plugin.js';
import ConfigModel from '../../../../webapp/model/config.js';
import AuthController from '../../../../webapp/controller/auth.js';
import { encryptSecret, decryptSecret } from '../../../../webapp/utils/crypto-secrets.js';

import { extendUserSchema } from '../model/ldapAuth.js';
import {
    assertConfigValid,
    normalizeIdentifier,
    normalizeUsername,
    resolveConfig
} from '../utils/directoryPresets.js';
import { decideLogin, DENY } from '../utils/loginDecision.js';
import {
    bindAsUser,
    buildSearchFilter,
    connectAndSearch,
    LdapCredentialsError,
    LdapUnavailableError
} from '../utils/ldapClient.js';
import {
    findUserByDirectoryId,
    resolveAccount,
    syncProfile,
    userHasAdminRole,
    usernameLinkingEnabled
} from '../utils/userResolver.js';

const PLUGIN_NAME = 'auth-ldap';
const SECRET_SALT = 'auth-ldap-bind';
const SECRET_PREFIX = 'enc:v1:';
const THROTTLE_CHECK = 'controller:auth-ldap:fail';
const THROTTLE_KEY = 'controller:auth-ldap:rateLimit:fail';

class LdapAuthController {

    static hooks = {
        onAuthBeforeLogin: { priority: 50 },
        onAuthGetLoginProviders: { priority: 100 },
        onPluginConfigBeforeSave: { priority: 100 }
    };

    static routes = [
        { method: 'POST', path: '/api/1/auth-ldap/admin/test', handler: 'apiAdminTest', auth: 'admin' },
        { method: 'GET', path: '/api/1/auth-ldap/admin/roles', handler: 'apiAdminRoles', auth: 'admin' }
    ];

    static async initialize() {
        extendUserSchema();
    }

    static _pluginModel() {
        return global.PluginModel || PluginModel;
    }

    static _configModel() {
        return global.ConfigModel || ConfigModel;
    }

    static _log() {
        return global.LogController;
    }

    static _redis() {
        return global.RedisManager || null;
    }

    static _t(req, key, fallback) {
        const value = global.i18n?.translate?.(req, key);
        if (!value || value === key) {
            return fallback;
        }
        return value;
    }

    static async _loadRawConfig() {
        const doc = await LdapAuthController._pluginModel().getByName(PLUGIN_NAME);
        return doc?.config || {};
    }

    static _decryptPassword(stored) {
        const value = stored == null ? '' : String(stored);
        if (!value) {
            return '';
        }
        if (!value.startsWith(SECRET_PREFIX)) {
            return value;
        }
        return decryptSecret(value.slice(SECRET_PREFIX.length), SECRET_SALT);
    }

    static async _getConfig() {
        const raw = await LdapAuthController._loadRawConfig();
        const resolved = resolveConfig(raw);
        if (resolved.bindPassword) {
            try {
                resolved.bindPassword = LdapAuthController._decryptPassword(resolved.bindPassword);
            } catch (error) {
                resolved.ready = false;
                resolved.decryptError = error.message;
            }
        }
        return resolved;
    }

    static async _lookupLocal(identifier) {
        const model = global.UserModel;
        const lowered = String(identifier || '').toLowerCase();
        let users = await model.find({ username: lowered }, { limit: 2 });
        if (!users.length) {
            users = await model.find({ email: lowered }, { limit: 2 });
        }
        const user = users[0] || null;
        if (!user) {
            return { localClass: 'none', user: null, localIsAdmin: false, localId: '' };
        }
        const linked = !!(user.ldap?.id) || user.passwordManagedBy === PLUGIN_NAME;
        return {
            localClass: linked ? 'linked' : 'unlinked',
            user,
            localIsAdmin: userHasAdminRole(user),
            localId: user.ldap?.id || ''
        };
    }

    static async _throttleState(identifier, config) {
        const redis = LdapAuthController._redis();
        if (!redis?.cacheGet) {
            return { throttled: false, retryAfter: 0 };
        }
        const raw = await redis.cacheGet(THROTTLE_KEY, identifier);
        const count = Number(raw || 0);
        if (!Number.isFinite(count) || count < config.maxFailedAttempts) {
            return { throttled: false, retryAfter: 0 };
        }
        let retryAfter = config.failureWindowMinutes * 60;
        if (redis.cacheCheckRateLimit) {
            const check = await redis.cacheCheckRateLimit(THROTTLE_CHECK, identifier, {
                limit: config.maxFailedAttempts,
                windowSeconds: config.failureWindowMinutes * 60
            });
            if (check && Number.isFinite(check.retryAfter)) {
                retryAfter = Math.ceil(check.retryAfter / 1000);
            }
        }
        return { throttled: true, retryAfter };
    }

    static async _countFailure(identifier, config) {
        const redis = LdapAuthController._redis();
        if (!redis?.cacheCheckRateLimit) {
            return;
        }
        await redis.cacheCheckRateLimit(THROTTLE_CHECK, identifier, {
            limit: config.maxFailedAttempts,
            windowSeconds: config.failureWindowMinutes * 60
        });
    }

    static async _resetThrottle(identifier) {
        const redis = LdapAuthController._redis();
        if (!redis?.cacheDel) {
            return;
        }
        await redis.cacheDel(THROTTLE_KEY, identifier);
    }

    static _safeMessage(error, password) {
        let message = error?.message || 'directory error';
        if (password && message.includes(password)) {
            message = message.split(password).join('[redacted]');
        }
        return message;
    }

    static async _gatherDirectory(config, identifier, password) {
        const filter = await buildSearchFilter(config.searchFilter, identifier);
        let searched;
        try {
            searched = await connectAndSearch(config, filter);
        } catch (error) {
            if (error instanceof LdapUnavailableError) {
                return { directoryError: true, error };
            }
            throw error;
        }
        const entries = searched.entries || [];
        if (entries.length !== 1) {
            return {
                directoryError: false,
                url: searched.url,
                entryCount: entries.length,
                entry: null,
                disabled: false,
                bindResult: null
            };
        }
        const entry = entries[0];
        if (entry.disabled || !entry.dn) {
            return {
                directoryError: false,
                url: searched.url,
                entryCount: 1,
                entry,
                disabled: entry.disabled || !entry.dn,
                bindResult: null
            };
        }
        try {
            await bindAsUser(config, searched.url, entry.dn, password);
            return {
                directoryError: false,
                url: searched.url,
                entryCount: 1,
                entry,
                disabled: false,
                bindResult: 'ok'
            };
        } catch (error) {
            if (error instanceof LdapUnavailableError) {
                return { directoryError: true, error, url: searched.url, entry };
            }
            if (error instanceof LdapCredentialsError) {
                return {
                    directoryError: false,
                    url: searched.url,
                    entryCount: 1,
                    entry,
                    disabled: false,
                    bindResult: error.expired ? 'expired' : 'invalid'
                };
            }
            throw error;
        }
    }

    static async onAuthBeforeLogin(context) {
        const { req, identifier, password } = context;
        const config = await LdapAuthController._getConfig();
        if (!config.ready) {
            return context;
        }
        const normalized = normalizeIdentifier(identifier, config.identifierNormalization);
        let local = { localClass: 'none', user: null, localIsAdmin: false, localId: '' };
        try {
            local = await LdapAuthController._lookupLocal(normalized);
        } catch (error) {
            LdapAuthController._log()?.logError?.(req, 'ldapAuth.onAuthBeforeLogin',
                `error: local lookup failed: ${error.message}`);
            context.deny = { ...DENY.unavailable };
            return context;
        }
        const started = Date.now();
        try {
            if (!password || !String(password).length || !normalized) {
                const decision = decideLogin({
                    emptyPassword: true,
                    localClass: local.localClass,
                    localIsAdmin: local.localIsAdmin,
                    linkAdminAccounts: config.linkAdminAccounts
                });
                LdapAuthController._applyDecision(context, decision, null);
                LdapAuthController._logDecision(req, normalized, decision, null, null, Date.now() - started);
                return context;
            }
            if (local.localClass === 'unlinked' && local.localIsAdmin && !config.linkAdminAccounts) {
                const decision = { result: 'aside', row: 1, log: 'unlinked admin, directory not contacted' };
                LdapAuthController._logDecision(req, normalized, decision, null, null, Date.now() - started);
                return context;
            }
            const throttle = await LdapAuthController._throttleState(normalized, config);
            if (throttle.throttled) {
                const decision = decideLogin({
                    emptyPassword: false,
                    localClass: local.localClass,
                    localIsAdmin: local.localIsAdmin,
                    linkAdminAccounts: config.linkAdminAccounts,
                    throttled: true,
                    retryAfter: throttle.retryAfter,
                    directoryError: false,
                    entryCount: 0,
                    disabled: false,
                    bindResult: null
                });
                LdapAuthController._applyDecision(context, decision, null);
                LdapAuthController._logDecision(req, normalized, decision, null, null, Date.now() - started);
                return context;
            }
            const directory = await LdapAuthController._gatherDirectory(config, normalized, password);
            let idMatchUser = null;
            if (directory.entry?.id) {
                idMatchUser = await findUserByDirectoryId(directory.entry.id);
                if (!idMatchUser && local.user && local.localId && local.localId === directory.entry.id) {
                    idMatchUser = local.user;
                }
            }
            const facts = {
                emptyPassword: false,
                localClass: local.localClass,
                localIsAdmin: local.localIsAdmin,
                linkAdminAccounts: config.linkAdminAccounts,
                throttled: false,
                directoryError: !!directory.directoryError,
                entryCount: directory.entryCount || 0,
                disabled: !!directory.disabled,
                bindResult: directory.bindResult || null,
                idMatchUser,
                localId: local.localId,
                entryId: directory.entry?.id || ''
            };
            if (directory.bindResult === 'ok' && directory.entry && !directory.entry.id) {
                facts.resolution = {
                    user: null,
                    reason: `directory entry has no ${config.idAttribute}`
                };
                LdapAuthController._log()?.logError?.(req, 'ldapAuth.onAuthBeforeLogin',
                    `error: directory entry ${directory.entry.dn || '-'} has no ${config.idAttribute}`);
            }
            let decision = decideLogin(facts);
            if (decision.countFailure) {
                await LdapAuthController._countFailure(normalized, config);
            }
            if (decision.result === 'resolve') {
                const resolution = await resolveAccount({ entry: directory.entry, config, req });
                facts.resolution = resolution;
                decision = decideLogin(facts);
            }
            if (decision.result === 'user') {
                const synced = await syncProfile(decision.user, directory.entry, config, req);
                decision = { ...decision, user: synced };
                await LdapAuthController._resetThrottle(normalized);
            }
            LdapAuthController._applyDecision(context, decision, directory.entry);
            LdapAuthController._logDecision(req, normalized, decision, directory.entry, directory.url, Date.now() - started);
        } catch (error) {
            const message = LdapAuthController._safeMessage(error, password);
            LdapAuthController._log()?.logError?.(req, 'ldapAuth.onAuthBeforeLogin', `error: ${message}`);
            if (local.localClass === 'unlinked') {
                return context;
            }
            context.deny = { ...DENY.unavailable };
        }
        return context;
    }

    static _applyDecision(context, decision, entry) {
        if (decision.result === 'user') {
            context.skipPasswordCheck = true;
            context.user = decision.user;
            context.authMethod = 'ldap';
            return;
        }
        if (decision.result === 'deny') {
            context.deny = decision.deny;
            context.authMethod = 'ldap';
        }
    }

    static _logDecision(req, identifier, decision, entry, url, elapsed) {
        const dn = entry?.dn || '-';
        const line = `row ${decision.row}: ${decision.log}; identifier=${identifier || '-'}; dn=${dn}; url=${url || '-'}; ${elapsed}ms`;
        const log = LdapAuthController._log();
        if (decision.result === 'deny') {
            log?.logError?.(req, 'ldapAuth.onAuthBeforeLogin', `error: ${line}`);
        } else if (decision.row === 9) {
            log?.logError?.(req, 'ldapAuth.onAuthBeforeLogin', `error: ${line}`);
        } else {
            log?.logInfo?.(req, 'ldapAuth.onAuthBeforeLogin', `success: ${line}`);
        }
    }

    static async onAuthGetLoginProviders(context) {
        const config = await LdapAuthController._getConfig();
        if (!config.ready) {
            return context;
        }
        context.providers = context.providers || [];
        context.providers.push({
            id: PLUGIN_NAME,
            type: 'credentials',
            label: config.loginLabel,
            order: 50
        });
        return context;
    }

    static async onPluginConfigBeforeSave(context) {
        const { req, configData } = context;
        assertConfigValid(configData);
        const resolved = resolveConfig(configData);
        if (resolved.linkByUsername === 'always' && global.appConfig?.controller?.user?.disableSignup !== true) {
            LdapAuthController._log()?.logWarning?.(req, 'ldapAuth.onPluginConfigBeforeSave',
                'warning: linkByUsername is always while signup is open');
        }
        const password = configData.bindPassword == null ? '' : String(configData.bindPassword);
        if (password && !password.startsWith(SECRET_PREFIX)) {
            configData.bindPassword = SECRET_PREFIX + encryptSecret(password, SECRET_SALT);
        }
    }

    static _requireAdmin(req, res) {
        if (!AuthController.isAdmin(req)) {
            LdapAuthController._log()?.logError?.(req, 'ldapAuth.apiAdminTest', 'error: admin role required');
            return LdapAuthController._sendError(req, res, 403, 'Administrator access required', 'FORBIDDEN');
        }
        return null;
    }

    static _sendError(req, res, status, message, code, extra) {
        if (global.CommonUtils?.sendError) {
            return global.CommonUtils.sendError(req, res, status, message, code, extra || null);
        }
        const body = { success: false, error: message, code };
        if (extra) {
            body.details = extra;
        }
        return res.status(status).json(body);
    }

    static async apiAdminRoles(req, res) {
        const denied = LdapAuthController._requireAdmin(req, res);
        if (denied) {
            return denied;
        }
        LdapAuthController._log()?.logRequest?.(req, 'ldapAuth.apiAdminRoles', '');
        const model = LdapAuthController._configModel();
        const admin = new Set(model.getEffectiveAdminRoles());
        const options = model.getEffectiveRoles()
            .filter((role) => !admin.has(role))
            .map((role) => ({ value: role, label: role }));
        LdapAuthController._log()?.logInfo?.(req, 'ldapAuth.apiAdminRoles', `success: ${options.length} roles`);
        return res.json({ success: true, data: options });
    }

    static async apiAdminTest(req, res) {
        const started = Date.now();
        const denied = LdapAuthController._requireAdmin(req, res);
        if (denied) {
            return denied;
        }
        const username = req.body?.username ? String(req.body.username) : '';
        const password = req.body?.password ? String(req.body.password) : '';
        LdapAuthController._log()?.logRequest?.(req, 'ldapAuth.apiAdminTest',
            JSON.stringify({ username: username || '(none)', password: password ? '(set)' : '(none)' }));
        const config = await LdapAuthController._getConfig();
        const steps = [];
        if (!config.ready) {
            steps.push({
                step: 'config',
                ok: false,
                ms: 0,
                detail: LdapAuthController._t(req, 'plugin.authLdap.test.notReady',
                    'Save a directory URL and a search base first.')
            });
            return res.json({ success: true, data: { steps } });
        }
        const normalized = username
            ? normalizeIdentifier(username, config.identifierNormalization)
            : '';
        let searched = null;
        const connectStarted = Date.now();
        try {
            if (!normalized) {
                const probeFilter = await buildSearchFilter(config.searchFilter, 'auth-ldap-probe');
                searched = await connectAndSearch(config, probeFilter);
            } else {
                const filter = await buildSearchFilter(config.searchFilter, normalized);
                searched = await connectAndSearch(config, filter);
            }
            const cert = searched.certificate
                ? ` certificate ${searched.certificate.subject || '-'} issuer ${searched.certificate.issuer || '-'}`
                : '';
            steps.push({
                step: 'connect',
                ok: true,
                ms: Date.now() - connectStarted,
                detail: `${searched.url} (${searched.tlsMode})${cert}`
            });
            steps.push({
                step: 'serviceBind',
                ok: true,
                ms: 0,
                detail: config.bindDn
                    ? config.bindDn
                    : LdapAuthController._t(req, 'plugin.authLdap.test.anonymous', 'anonymous')
            });
        } catch (error) {
            steps.push({
                step: 'connect',
                ok: false,
                ms: Date.now() - connectStarted,
                detail: LdapAuthController._safeMessage(error, password)
            });
            LdapAuthController._log()?.logInfo?.(req, 'ldapAuth.apiAdminTest',
                `success: connection failed in ${Date.now() - started}ms`);
            return res.json({ success: true, data: { steps } });
        }
        if (!normalized) {
            steps.push({
                step: 'search',
                ok: true,
                ms: 0,
                detail: LdapAuthController._t(req, 'plugin.authLdap.test.noUsername',
                    'No test username. Connection and service bind succeeded.')
            });
            return res.json({ success: true, data: { steps } });
        }
        const entries = searched.entries || [];
        const entry = entries.length === 1 ? entries[0] : null;
        const searchDetail = entry
            ? [
                `count ${entries.length}`,
                `dn ${entry.dn || '-'}`,
                `login ${entry.login || '-'}`,
                `id ${entry.id || '-'} (${entry.idFormat})`,
                `email ${entry.email || '-'}`,
                `name ${entry.firstName || ''} ${entry.lastName || ''}`.trim(),
                `disabled ${entry.disabled ? 'yes' : 'no'}`,
                `jPulse username: ${entry.login ? normalizeUsername(entry.login) : '-'}`
            ].join('; ')
            : `count ${entries.length}`;
        steps.push({
            step: 'search',
            ok: entries.length === 1 && !!entry?.id,
            ms: 0,
            detail: searchDetail
        });
        if (password && entry?.dn && !entry.disabled) {
            const bindStarted = Date.now();
            try {
                await bindAsUser(config, searched.url, entry.dn, password);
                steps.push({
                    step: 'userBind',
                    ok: true,
                    ms: Date.now() - bindStarted,
                    detail: LdapAuthController._t(req, 'plugin.authLdap.test.bindOk', 'Bind succeeded.')
                });
            } catch (error) {
                const sub = error instanceof LdapCredentialsError && error.subCode ? ` data ${error.subCode}` : '';
                steps.push({
                    step: 'userBind',
                    ok: false,
                    ms: Date.now() - bindStarted,
                    detail: `${LdapAuthController._safeMessage(error, password)}${sub}`
                });
            }
        }
        if (entry) {
            const local = await LdapAuthController._lookupLocal(normalized);
            const preview = await resolveAccount({ entry, config, dryRun: true, req });
            const warnings = [];
            if (local.localClass === 'unlinked' && local.localIsAdmin && !config.linkAdminAccounts) {
                warnings.push(LdapAuthController._t(req, 'plugin.authLdap.test.adminTakesLogin',
                    'An unlinked local admin with this name takes the login. The directory user cannot sign in with this name.'));
            }
            if (!usernameLinkingEnabled(config)) {
                warnings.push(LdapAuthController._t(req, 'plugin.authLdap.test.usernameLinkSkipped',
                    'Username linking is off for the current signup setting.'));
            }
            if (preview.warning) {
                warnings.push(preview.warning);
            }
            const who = preview.username || preview.user?.username || '-';
            steps.push({
                step: 'resolution',
                ok: preview.rule !== 'not-provisioned' && preview.rule !== 'ambiguous',
                ms: 0,
                detail: [
                    `rule ${preview.rule}`,
                    `jPulse user ${who}`,
                    warnings.length ? `warning: ${warnings.join(' ')}` : ''
                ].filter(Boolean).join('; ')
            });
        }
        LdapAuthController._log()?.logInfo?.(req, 'ldapAuth.apiAdminTest',
            `success: completed in ${Date.now() - started}ms`);
        return res.json({ success: true, data: { steps } });
    }
}

export default LdapAuthController;

// EOF plugins/auth-ldap/webapp/controller/ldapAuth.js

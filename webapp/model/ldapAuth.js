/**
 * @name            jPulse Framework / Plugins / Auth-LDAP / WebApp / Model / LDAP Auth
 * @tagline         user.ldap schema extension and profile cards
 * @description     Read-only directory account block on the admin and user profile
 * @file            plugins/auth-ldap/webapp/model/ldapAuth.js
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           60%, Cursor 3.21, Grok 4.7
 */

export const AUTH_LDAP_ICON = '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" /><circle cx="12" cy="12" r="3" /><path d="M16 19a4 4 0 0 0-8 0" /></svg>';

const readOnly = { visible: true, readOnly: true };

function field(label, extra) {
    return {
        type: 'string',
        label,
        adminCard: { ...readOnly },
        userCard: { ...readOnly },
        ...(extra || {})
    };
}

export function extendUserSchema() {
    const model = global.UserModel;
    if (!model || typeof model.extendSchema !== 'function') {
        return;
    }
    model.extendSchema({
        ldap: {
            _meta: {
                plugin: 'auth-ldap',
                adminCard: {
                    visible: true,
                    label: '{{i18n.plugin.authLdap.card.adminLabel}}',
                    icon: AUTH_LDAP_ICON,
                    order: 91
                },
                userCard: {
                    visible: true,
                    label: '{{i18n.plugin.authLdap.card.userLabel}}',
                    icon: AUTH_LDAP_ICON,
                    order: 21
                }
            },
            id: field('{{i18n.plugin.authLdap.card.id}}'),
            dn: field('{{i18n.plugin.authLdap.card.dn}}'),
            username: field('{{i18n.plugin.authLdap.card.username}}'),
            createdVia: field('{{i18n.plugin.authLdap.card.createdVia}}'),
            linkedAt: field('{{i18n.plugin.authLdap.card.linkedAt}}', { type: 'date' }),
            lastLoginAt: field('{{i18n.plugin.authLdap.card.lastLoginAt}}', { type: 'date' }),
            managedNote: {
                type: 'string',
                label: '{{i18n.plugin.authLdap.card.managedNote}}',
                showIf: 'hasValue',
                adminCard: { visible: true, readOnly: true },
                userCard: { visible: true, readOnly: true }
            }
        }
    });
}

// EOF plugins/auth-ldap/webapp/model/ldapAuth.js

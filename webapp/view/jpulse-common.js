/*
 * @name            jPulse Framework / Plugins / Auth-LDAP / WebApp / View / jPulse Common JavaScript
 * @tagline         Test connection dialog and role options for the config page
 * @description     Appended to the framework common JavaScript
 * @file            plugins/auth-ldap/webapp/view/jpulse-common.js
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           50%, Cursor 3.21, Grok 4.7
 */

if (!window.jPulse) {
    window.jPulse = {};
}
if (!window.jPulse.plugins) {
    window.jPulse.plugins = {};
}

window.jPulse.plugins.authLdap = {
    /**
     * Config-page button. Asks for an optional username and password, then shows each step.
     * The password is sent once to the admin test API and is not written into the page.
     * @param {HTMLButtonElement} [btn]
     */
    testConnection: async function(btn) {
        const escape = jPulse.string.escapeHtml;
        const message = '<div class="jp-form-group">' +
            '<label class="jp-form-label" for="auth-ldap-test-username">Username</label>' +
            '<input id="auth-ldap-test-username" class="jp-form-input" type="text" autocomplete="off">' +
            '</div>' +
            '<div class="jp-form-group">' +
            '<label class="jp-form-label" for="auth-ldap-test-password">Password</label>' +
            '<input id="auth-ldap-test-password" class="jp-form-input" type="password" autocomplete="off">' +
            '</div>' +
            '<div id="auth-ldap-test-steps"></div>';
        await jPulse.UI.confirmDialog({
            title: 'Test directory connection',
            message: message,
            type: 'info',
            minWidth: 480,
            buttons: {
                Close: function() {},
                Test: async function(dialog) {
                    const username = dialog.querySelector('#auth-ldap-test-username').value.trim();
                    const password = dialog.querySelector('#auth-ldap-test-password').value;
                    const stepsEl = dialog.querySelector('#auth-ldap-test-steps');
                    if (btn) {
                        btn.disabled = true;
                    }
                    try {
                        const body = {};
                        if (username) {
                            body.username = username;
                        }
                        if (password) {
                            body.password = password;
                        }
                        const response = await jPulse.api.post('/api/1/auth-ldap/admin/test', body);
                        const steps = (response && response.data && response.data.steps) || [];
                        stepsEl.innerHTML = '<ul class="jp-list">' + steps.map(function(step) {
                            const mark = step.ok ? '✓' : '✗';
                            return '<li>' + mark + ' ' + escape(step.step) + ': ' + escape(step.detail || '') +
                                (step.ms ? ' (' + escape(String(step.ms)) + ' ms)' : '') + '</li>';
                        }).join('') + '</ul>';
                    } catch (error) {
                        stepsEl.innerHTML = '<p>' + escape((error && error.message) || 'Test failed') + '</p>';
                    } finally {
                        if (btn) {
                            btn.disabled = false;
                        }
                    }
                    return { dontClose: true };
                }
            }
        });
    },

    /**
     * Multiselect options for jitDefaultRoles. Admin roles are already removed by the server.
     * @returns {Promise<Array<{value: string, label: string}>>}
     */
    loadRoleOptions: async function() {
        const response = await jPulse.api.get('/api/1/auth-ldap/admin/roles');
        return (response && response.data) || [];
    }
};

if (window.jPulse.schemaForm && typeof window.jPulse.schemaForm.register === 'function') {
    try {
        window.jPulse.schemaForm.register('authLdap.loadRoleOptions', window.jPulse.plugins.authLdap.loadRoleOptions);
    } catch (error) {
        // A second evaluation of this appended file keeps the first registration.
    }
}

// EOF plugins/auth-ldap/webapp/view/jpulse-common.js

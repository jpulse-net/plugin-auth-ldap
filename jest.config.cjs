/**
 * @name            jPulse Framework / Plugins / Auth-LDAP / Jest Configuration
 * @tagline         Delegate Jest to the parent jPulse framework checkout
 * @description     Unit tests need that repo's Babel transform, globalSetup, and .jpulse/app.json
 * @file            plugins/auth-ldap/jest.config.cjs
 * @version         1.0.1
 * @release         2026-12-14
 * @repository      https://github.com/jpulse-net/plugin-auth-ldap
 * @author          jPulse Team, https://jpulse.net
 * @copyright       2026 Peter Thoeny, https://twiki.org & https://github.com/peterthoeny/
 * @license         BUSL-1.1
 * @genai           40%, Cursor 3.21, Grok 4.7
 */

const fs = require('fs');
const path = require('path');

const frameworkRoot = path.resolve(__dirname, '../..');
const frameworkSetup = path.join(frameworkRoot, 'webapp/tests/setup/global-setup.mjs');
const frameworkPkg = path.join(frameworkRoot, 'package.json');

if (!fs.existsSync(frameworkSetup) || !fs.existsSync(frameworkPkg)) {
    throw new Error(
        'auth-ldap unit tests need the jPulse framework as ../..\n' +
        'From this directory: npm test\n' +
        'From the framework root: npx jest plugins/auth-ldap/webapp/tests/unit --runInBand'
    );
}

process.chdir(frameworkRoot);

module.exports = {
    rootDir: frameworkRoot,
    transform: {
        '^.+\\.js$': [
            'babel-jest',
            { configFile: path.join(frameworkRoot, 'babel.config.cjs') }
        ]
    },
    testMatch: [
        '<rootDir>/plugins/auth-ldap/webapp/tests/**/*.test.js'
    ],
    testEnvironment: 'node',
    setupFiles: [
        '<rootDir>/webapp/tests/setup/env-setup.js'
    ],
    globalSetup: '<rootDir>/webapp/tests/setup/global-setup.mjs',
    globalTeardown: '<rootDir>/webapp/tests/setup/global-teardown.mjs'
};

// EOF plugins/auth-ldap/jest.config.cjs

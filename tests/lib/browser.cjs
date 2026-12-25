'use strict';
/**
 * Shared cross-platform Playwright browser & environment helper for LianSec UI tests.
 * Replaces hardcoded Windows Edge paths and duplicated auth route stubs.
 */
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..', '..');
const { chromium } = require(path.join(ROOT, 'app', 'frontend', 'node_modules', 'playwright-core'));

function resolveExecutablePath() {
    if (process.env.PLAYWRIGHT_EXECUTABLE_PATH) {
        return process.env.PLAYWRIGHT_EXECUTABLE_PATH;
    }
    const candidates = process.platform === 'win32'
        ? [
            'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
            'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
            'C:/Program Files/Google/Chrome/Application/chrome.exe',
        ]
        : [
            '/usr/bin/chromium',
            '/usr/bin/chromium-browser',
            '/usr/bin/google-chrome',
            '/usr/bin/microsoft-edge',
        ];
    return candidates.find(candidate => fs.existsSync(candidate));
}

function getBaseUrl() {
    return (process.env.LIANSEC_BASE_URL || 'http://127.0.0.1:18677').replace(/\/$/, '');
}

function getPentestUrl() {
    return (process.env.LIANSEC_PENTEST_URL || 'http://127.0.0.1:18681').replace(/\/$/, '');
}

async function launchBrowser(options = {}) {
    const executablePath = resolveExecutablePath();
    return chromium.launch({
        headless: true,
        ...(executablePath ? { executablePath } : {}),
        ...options,
    });
}

module.exports = {
    ROOT,
    chromium,
    resolveExecutablePath,
    getBaseUrl,
    getPentestUrl,
    launchBrowser,
};

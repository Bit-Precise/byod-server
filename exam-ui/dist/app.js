// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
// The student UI is served by the BYOD server itself.  Keeping this relative
// to the current origin allows the same bundle to run in staging and in local
// development without rebuilding Chromium or hard-coding an API origin.
const serviceOrigin = window.location.origin;
const storageToken = 'byod.browser_token';
const storageSession = 'byod.session_id';
const storageExam = 'byod.exam_id';
const title = document.querySelector('#title');
const message = document.querySelector('#message');
const entrySection = document.querySelector('#entry-section');
const entryError = document.querySelector('#entry-error');
const targetSection = document.querySelector('#target-section');
const targetElement = document.querySelector('#target');
const scheduleSection = document.querySelector('#schedule-section');
const scheduleElement = document.querySelector('#schedule');
const countdownElement = document.querySelector('#countdown');
const errorElement = document.querySelector('#error');
const status = document.querySelector('#status');
const launch = document.querySelector('#launch');
const end = document.querySelector('#end');
const login = document.querySelector('#login');
const logout = document.querySelector('#logout');
const examList = document.querySelector('#exam-list');
let accountCSRF = '';
let heartbeatTimer;
let countdownTimer;
let startPollTimer;
let currentConfig;
let currentSessionID = '';
class ExamDiagnostics {
    start = performance.now();
    steps = [];
    last = new Map();
    pending = [];
    current = '';
    startup = document.documentElement?.dataset.startupDiagnostics === 'true';
    traces = new Set((document.documentElement?.dataset.traces || '').split(' '));
    version = navigator.userAgent.match(/\bBYODBrowser\/(\d{2,3}\.\d{1,3}\.\d{1,6}\.\d{1,5})\b/)?.[1];
    installation = '';
    device = '';
    visit = '';
    pendingList;
    submission;
    csrf = '';
    generation = 0;
    active = false;
    enabledWindow = false;
    capable = false;
    attempting = false;
    abort = new AbortController();
    path = '/v1/browser/diagnostics';
    heartbeats = 0;
    grant = '';
    grantUntil = 0;
    binding = '';
    renewal;
    box = document.querySelector('#diagnostic');
    code = document.querySelector('#diagnostic-code');
    delivery = document.querySelector('#diagnostic-state');
    constructor() {
        const copy = document.querySelector('#copy-diagnostic');
        copy?.addEventListener('click', () => {
            if (!this.code || !this.current)
                return;
            const select = () => {
                const range = document.createRange();
                range.selectNodeContents(this.code);
                const selection = window.getSelection();
                selection?.removeAllRanges();
                selection?.addRange(range);
                copy.textContent = '已选中，请按 Ctrl+C';
            };
            if (!navigator.clipboard)
                return select();
            void navigator.clipboard.writeText(this.code.textContent || '')
                .then(() => { copy.textContent = '已复制'; }, select);
        });
        if (window.parent === window || serviceOrigin !== 'https://exam.cs.ac.cn')
            return;
        window.addEventListener('pagehide', () => this.stop());
        window.addEventListener('message', (event) => {
            if (event.source !== window.parent || event.origin !== 'grips://exam.cs.ac.cn' ||
                event.data?.channel !== 'byod-browser' ||
                event.data?.type !== 'diagnosticCapability' || event.data.enabled !== true ||
                this.enabledWindow)
                return;
            this.enabledWindow = true;
            this.step('bridge_ready');
            const params = new URLSearchParams(location.search);
            if (this.tracing('device') && event.data.device?.build) {
                this.device = this.deviceHeader(event.data.device);
            }
            if (this.tracing('timeline')) {
                if (typeof event.data.installation === 'string' && /^[a-f0-9]{32}$/.test(event.data.installation))
                    this.installation = event.data.installation;
                try {
                    // Only the original tab may carry a pre-login visit through Connect.
                    const previous = sessionStorage.getItem('byod.login.visit');
                    sessionStorage.removeItem('byod.login.visit');
                    if (params.get('auth') === '1' && previous && /^[a-f0-9]{32}$/.test(previous))
                        this.visit = previous;
                }
                catch { /* Storage may be unavailable. */ }
                if (!this.visit)
                    this.visit = crypto.randomUUID().replaceAll('-', '');
            }
            this.flushSubmission();
            if (!params.toString() && this.startup && this.tracing('startup')) {
                this.traceStartup(event.data.processMs, event.data.bridgeMs);
            }
            if (params.has('target') || params.get('action') === 'complete')
                this.resume();
            this.enable();
        });
        // The probe is the HTTPS module's ready receipt. Also solicit the
        // existing bridge reply independently of the iframe load callback.
        window.parent.postMessage({ channel: 'byod-browser', type: 'ready' }, 'grips://exam.cs.ac.cn');
        window.parent.postMessage({ channel: 'byod-browser', type: 'diagnosticProbe', device: this.traces.has('device') }, 'grips://exam.cs.ac.cn');
        // Only this first-party module. Never read arbitrary exception messages,
        // stack strings, filenames, promise rejection values or request arguments.
        window.addEventListener('error', (e) => {
            if (!this.active || e.filename !== serviceOrigin + '/exam-assets/app.js')
                return;
            const type = e.error instanceof TypeError ? 'TypeError' :
                e.error instanceof RangeError ? 'RangeError' :
                    e.error instanceof ReferenceError ? 'ReferenceError' :
                        e.error instanceof SyntaxError ? 'SyntaxError' : 'Other';
            this.fail('script', 'exception', { type, line: e.lineno, column: e.colno });
        });
        window.addEventListener('unhandledrejection', () => {
            if (this.active)
                this.fail('script', 'unhandled_rejection');
        });
    }
    tracing(group) {
        return this.enabledWindow && this.traces.has(group);
    }
    rememberLogin() {
        if (this.visit) {
            try {
                sessionStorage.setItem('byod.login.visit', this.visit);
            }
            catch { /* Optional. */ }
        }
    }
    // Only the trusted Grips parent can supply the native snapshot. Do not
    // collect identifiers via web APIs or forward the general environment.
    deviceHeader(native) {
        try {
            const { os, build, patch, server, arch, vendor, model, cpu, threads, ram, installed, free, power, remote, fingerprint } = native;
            const connection = navigator.connection;
            const bytes = new TextEncoder().encode(JSON.stringify({
                os, build, patch, server, arch, vendor, model, cpu, threads, ram,
                installed, free, power, remote, fingerprint,
                width: window.screen?.width, height: window.screen?.height,
                scale: Math.round(window.devicePixelRatio * 100) || undefined,
                touch: navigator.maxTouchPoints > 0, network: connection?.effectiveType,
            }));
            return bytes.length <= 1024 ? btoa(String.fromCharCode(...bytes)) : '';
        }
        catch {
            return '';
        }
    }
    correlation(session = '') {
        const headers = {};
        if (this.tracing('device') && this.device)
            headers['X-BYOD-Device'] = this.device;
        if (!this.tracing('timeline'))
            return headers;
        if (this.installation)
            headers['X-BYOD-Installation'] = this.installation;
        if (this.visit)
            headers['X-BYOD-Visit'] = this.visit;
        if (/^[A-Za-z0-9_-]{24}$/.test(session))
            headers['X-BYOD-Session'] = session;
        return headers;
    }
    // A return from the exam may complete before /auth/me or the bridge.
    // Never wait for either to submit, and never retry a submission.
    submitted(session, ms) {
        if (!this.traces.has('exam_complete') || ms < 0 || ms > 1800000)
            return;
        this.submission = { session, ms: Math.round(ms), csrf: this.csrf };
        this.flushSubmission();
    }
    submissionAccount(account) {
        if (this.submission && account?.capabilities?.diagnostics && account.csrf_token) {
            this.submission.csrf = account.csrf_token;
            this.flushSubmission();
        }
    }
    flushSubmission() {
        if (!this.submission?.csrf || !this.tracing('exam_complete'))
            return;
        const { session, ms, csrf } = this.submission;
        this.submission = undefined;
        try {
            void fetch(this.path, {
                method: 'POST', credentials: 'same-origin', redirect: 'error', referrerPolicy: 'no-referrer',
                keepalive: true, signal: AbortSignal.timeout(5000),
                headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf, ...this.correlation(session) },
                body: JSON.stringify({ schema: 1, event_id: crypto.randomUUID().replaceAll('-', ''),
                    component: 'exam_ui', stage: 'complete', reason: 'completed', browser_version: this.version, timings_ms: [ms] }),
            }).catch(() => { });
        }
        catch { /* Optional. */ }
    }
    traceStartup(processMs, bridgeMs) {
        // Anonymous startup never sends cookies, referrers or account fields.
        if (!this.version)
            return;
        const cold = Number.isInteger(processMs) && processMs > 0 && processMs <= 120000 &&
            Number.isInteger(bridgeMs) && bridgeMs >= 0 && bridgeMs <= 120000;
        const timings = cold ? [processMs, bridgeMs] : [Math.round(performance.now())];
        if (timings[0] > 240000)
            return;
        void fetch(this.path + '/startup', {
            method: 'POST', credentials: 'omit', cache: 'no-store', redirect: 'error',
            referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(3500),
            headers: { 'Content-Type': 'application/json', 'X-BYOD-Startup': '1', ...this.correlation() },
            body: JSON.stringify({ schema: 1, component: 'exam_ui', stage: cold ? 'startup' : 'entry',
                reason: 'completed', browser_version: this.version, timings_ms: timings }),
        }).catch(() => { });
    }
    measure(stage, ...points) {
        // A fast account/list response can beat the native capability handshake.
        // Retain just the timing points until both sides have opted in.
        if (stage === 'exam_list' && this.capable && !this.enabledWindow && this.traces.has('exam_list')) {
            this.pendingList = points;
            return;
        }
        if (!this.active || !this.tracing(stage === 'exam_list' ? 'exam_list' : 'exam_start'))
            return;
        // Each operation has a fixed phase order. Never include waiting between
        // choosing an exam and explicitly confirming the start.
        const times = points.slice(1).map((end, i) => Math.round(end - points[i]));
        if (times.some(ms => ms < 0 || ms > 1800000))
            return;
        try {
            void this.post(this.path, JSON.stringify({ schema: 1, event_id: crypto.randomUUID().replaceAll('-', ''),
                component: 'exam_ui', stage, reason: 'completed', browser_version: this.version,
                timings_ms: times })).catch(() => { });
        }
        catch { /* Optional performance data must never interrupt an exam. */ }
    }
    account(data) {
        const csrf = data?.csrf_token;
        if (typeof csrf !== 'string' || !csrf || data?.capabilities?.diagnostics !== true) {
            this.stop();
            return;
        }
        if (this.csrf && this.csrf !== csrf)
            this.stop();
        this.capable = true;
        this.csrf = csrf;
        this.enable();
    }
    // A reload/return can bypass the ordinary account lookup. This optional
    // lookup is never awaited by bootstrap, native policy or submission.
    resume() {
        if (!this.enabledWindow || this.capable || this.attempting)
            return;
        this.attempting = true;
        const generation = this.generation;
        void fetch('/auth/me', { credentials: 'same-origin', cache: 'no-store',
            redirect: 'error', signal: AbortSignal.timeout(5000) })
            .then(r => r.ok ? r.json() : null)
            .then(data => { if (generation === this.generation)
            this.account(data); })
            .catch(() => { }).finally(() => { this.attempting = false; });
    }
    enable() {
        if (this.active || !this.enabledWindow || !this.capable)
            return;
        this.active = true;
        void this.requestGrant();
        if (this.pendingList) {
            const points = this.pendingList;
            this.pendingList = undefined;
            this.measure('exam_list', ...points);
        }
    }
    async requestGrant() {
        const generation = this.generation;
        try {
            const response = await this.post(this.path + '/grant', '{}');
            if (!response.ok)
                return;
            const data = await response.json();
            if (generation === this.generation && typeof data?.nonce === 'string' &&
                /^[a-zA-Z0-9_-]{43}$/.test(data.nonce)) {
                this.grant = data.nonce;
                this.binding = typeof data.binding === 'string' && /^[0-9a-f]{32}$/.test(data.binding) ?
                    data.binding : '';
                this.renewal = window.setTimeout(() => {
                    if (generation === this.generation && this.active)
                        void this.requestGrant();
                }, 25 * 60000);
                this.grantUntil = performance.now() + 29 * 60000;
            }
        }
        catch { /* Optional pilot. Do not retry through the failure handler. */ }
    }
    nativeConfig() {
        if (!this.active || !this.grant || performance.now() >= this.grantUntil)
            return {};
        return { diagnosticNonce: this.grant, diagnosticBinding: this.binding,
            traceTunnel: this.tracing('xhttp'), traceCrash: this.tracing('crash') };
    }
    stop() {
        this.generation++;
        if (this.capable)
            this.visit = '';
        this.pendingList = undefined;
        this.abort.abort();
        this.abort = new AbortController();
        this.active = this.capable = false;
        window.clearTimeout(this.renewal);
        this.csrf = this.grant = this.binding = this.current = '';
        this.grantUntil = 0;
        this.pending = [];
        this.steps = [];
        this.heartbeats = 0;
        this.last.clear();
        this.start = performance.now();
        if (this.box)
            this.box.hidden = true;
    }
    step(stage, result = 'ok') {
        if (!this.enabledWindow)
            return;
        this.steps.push({ stage, result, elapsed_ms: Math.min(86400000, Math.floor(performance.now() - this.start)) });
        if (this.steps.length > 12)
            this.steps.shift();
    }
    epoch() { return this.generation; }
    heartbeat(ok, detail = {}) {
        if (ok) {
            if (this.heartbeats)
                this.step('heartbeat', 'recovered');
            this.heartbeats = 0;
        }
        else if (++this.heartbeats === 3) {
            this.fail('heartbeat', detail.status ? 'http_5xx' : 'network', detail);
        }
    }
    fail(stage, reason, detail = {}) {
        if (!this.enabledWindow)
            return;
        try {
            const now = performance.now();
            const key = stage + '/' + reason;
            if (now - (this.last.get(key) ?? -Infinity) < 60000)
                return;
            this.last.set(key, now);
            this.step(stage, 'failed');
            const id = crypto.randomUUID().replaceAll('-', '');
            this.current = id;
            if (this.code && this.box && this.delivery) {
                this.code.textContent = id.substring(0, 12).toUpperCase().match(/.{4}/g).join('-');
                this.delivery.textContent = '仅本地记录';
                this.box.hidden = false;
                const button = document.querySelector('#copy-diagnostic');
                if (button)
                    button.textContent = '复制诊断码';
            }
            if (this.pending.length >= 16)
                return;
            const ms = detail.elapsed;
            const version = this.version;
            const traceGroup = stage === 'account_lookup' || stage === 'exam_list' ? 'exam_list' :
                stage === 'complete' ? 'exam_complete' :
                    ['session_create', 'config', 'session_restore', 'start', 'ticket'].includes(stage) ? 'exam_start' : '';
            const timings_ms = traceGroup && this.tracing(traceGroup) && ms !== undefined && ms >= 0 && ms <= 1800000 ?
                [Math.round(ms)] : undefined;
            if (!this.active) {
                if (this.startup && version && (stage === 'account_lookup' ||
                    (stage === 'bridge' && reason === 'timeout'))) {
                    // The anonymous path cannot accept a reference, ID or breadcrumbs.
                    void fetch(this.path + '/startup', {
                        method: 'POST', credentials: 'omit', redirect: 'error',
                        referrerPolicy: 'no-referrer', cache: 'no-store',
                        headers: { 'Content-Type': 'application/json', 'X-BYOD-Startup': '1', ...this.correlation() },
                        signal: AbortSignal.any([this.abort.signal, AbortSignal.timeout(3500)]),
                        body: JSON.stringify({ schema: 1, component: 'exam_ui', stage, reason, browser_version: version, timings_ms }),
                    }).then(async (response) => {
                        if (response.status !== 202)
                            return;
                        const result = await response.json();
                        if (this.current !== id || !this.code || !this.delivery ||
                            !/^[0-9a-f]{12}$/.test(result.code))
                            return;
                        this.code.textContent = result.code.toUpperCase().match(/.{4}/g).join('-');
                        this.delivery.textContent = '诊断服务已接收';
                    }).catch(() => { });
                }
                return;
            }
            const body = JSON.stringify({
                schema: 1, event_id: id, component: 'exam_ui', stage, reason,
                browser_version: version, timings_ms, http_status: detail.status,
                duration_bucket: ms === undefined ? undefined : ms < 1000 ? 'lt_1s' :
                    ms < 3000 ? '1s_3s' : ms < 10000 ? '3s_10s' : ms < 30000 ? '10s_30s' : 'ge_30s',
                diagnostic_ref: detail.ref && /^[0-9a-f]{32}$/.test(detail.ref) ? detail.ref : undefined,
                exception_type: detail.type, line: detail.line, column: detail.column, steps: this.steps,
            });
            if (body.length > 8192)
                return;
            this.pending.push({ id, body, created: now });
            if (this.pending.length === 1)
                void this.drain(this.generation);
        }
        catch { /* Fail open for exams, closed for diagnostics. */ }
    }
    post(path, body) {
        return fetch(path, {
            method: 'POST', credentials: 'same-origin', cache: 'no-store',
            redirect: 'error', referrerPolicy: 'no-referrer',
            signal: AbortSignal.any([this.abort.signal, AbortSignal.timeout(5000)]),
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.csrf, ...this.correlation(currentSessionID) }, body,
        });
    }
    async drain(generation) {
        while (this.pending.length && generation === this.generation) {
            const item = this.pending[0];
            for (let attempt = 0; attempt < 3; attempt++) {
                if (generation !== this.generation)
                    return;
                if (performance.now() - item.created >= 300000)
                    break;
                let delay = 1000 * (1 << attempt) + Math.random() * 500;
                try {
                    const response = await this.post(this.path, item.body);
                    if (generation !== this.generation)
                        return;
                    if (response.status === 202 && this.delivery && item.id === this.current) {
                        this.delivery.textContent = '诊断服务已接收';
                    }
                    if (response.status === 401 || response.status === 403) {
                        this.stop();
                        return;
                    }
                    if (response.status === 429) {
                        const seconds = Number(response.headers.get('Retry-After'));
                        if (!(seconds > 0 && seconds <= 60))
                            break;
                        delay = seconds * 1000;
                    }
                    else if (response.status < 500)
                        break;
                }
                catch { /* Only this diagnostic event is eligible for a retry. */ }
                if (attempt < 2)
                    await new Promise(resolve => setTimeout(resolve, delay));
            }
            if (generation === this.generation)
                this.pending.shift();
        }
    }
}
const diagnostics = new ExamDiagnostics();
async function controlRequest(stage, input, init) {
    const start = performance.now();
    let response;
    // Observe a slow operation without cancelling or reissuing the request.
    const epoch = diagnostics.epoch();
    let timedOut = false;
    const slow = stage === 'heartbeat' ? undefined : window.setTimeout(() => {
        if (epoch !== diagnostics.epoch())
            return;
        timedOut = true;
        diagnostics.fail(stage, stage === 'complete' ? 'outcome_unknown' : 'timeout', { elapsed: performance.now() - start });
    }, 30000);
    try {
        response = await fetch(input, init);
    }
    catch (error) {
        if (epoch !== diagnostics.epoch())
            throw error;
        const detail = { elapsed: performance.now() - start };
        if (stage === 'heartbeat')
            diagnostics.heartbeat(false, detail);
        else if (!timedOut)
            diagnostics.fail(stage, stage === 'complete' ? 'outcome_unknown' : 'network', detail);
        throw error;
    }
    finally {
        window.clearTimeout(slow);
    }
    if (epoch !== diagnostics.epoch())
        return response;
    const status = response.status;
    const detail = { status, elapsed: performance.now() - start,
        ref: response.headers.get('X-BYOD-Diagnostic-Ref') };
    if (status === 401) {
        diagnostics.stop();
    }
    else if (status === 410 || status === 403 && stage === 'session_create') {
        diagnostics.step(stage, status === 410 ? 'expired' : 'denied');
    }
    else if (stage === 'heartbeat') {
        if (status >= 500)
            diagnostics.heartbeat(false, detail);
        else if (!response.ok)
            diagnostics.heartbeat(true);
    }
    else if (!response.ok && !timedOut && !(status === 409 && stage === 'start')) {
        diagnostics.fail(stage, stage === 'complete' && status >= 500 ? 'outcome_unknown' :
            status >= 500 ? 'http_5xx' : 'unexpected_http', detail);
    }
    else if (response.ok && stage === 'complete') {
        diagnostics.step(stage);
    }
    return response;
}
async function readControlJSON(stage, response) {
    let value;
    try {
        value = await response.json();
    }
    catch (error) {
        diagnostics.fail(stage, 'invalid_json');
        throw error;
    }
    const invalid = !value || typeof value !== 'object' ||
        (stage === 'account_lookup' && (typeof value.csrf_token !== 'string' || !value.csrf_token)) ||
        (stage === 'exam_list' && (!Array.isArray(value) ||
            !value.every(item => item && typeof item.id === 'string' && item.id))) ||
        (stage === 'session_create' && (!value.session_id || !value.browser_token)) ||
        ((stage === 'session_restore' || stage === 'heartbeat') && typeof value.state !== 'string');
    if (invalid) {
        diagnostics.fail(stage, 'invalid_response');
        throw new Error('invalid control response');
    }
    if (stage === 'heartbeat')
        diagnostics.heartbeat(true);
    else if (stage !== 'ticket' && stage !== 'config' && stage !== 'start')
        diagnostics.step(stage, stage === 'exam_list' && !value.length ? 'empty' : 'ok');
    return value;
}
const embeddedInBrowserShell = window.parent !== window;
let nativeBridgeReady = !embeddedInBrowserShell;
if (embeddedInBrowserShell) {
    setTimeout(() => {
        if (!nativeBridgeReady)
            diagnostics.fail('bridge', 'timeout');
    }, 10000);
}
const nativeBridgeQueue = [];
window.addEventListener('message', (event) => {
    if (!embeddedInBrowserShell || event.source !== window.parent ||
        event.origin !== 'grips://exam.cs.ac.cn')
        return;
    const message = event.data;
    if (message?.channel !== 'byod-browser' || message.type !== 'ready')
        return;
    nativeBridgeReady = true;
    while (nativeBridgeQueue.length) {
        const queued = nativeBridgeQueue.shift();
        window.parent.postMessage(queued, 'grips://exam.cs.ac.cn');
        if (queued.name === 'setByodTunnelConfig')
            diagnostics.step('policy_sent');
    }
});
function sendNativeMessage(name, args) {
    const message = { channel: 'byod-browser', name, args };
    if (!embeddedInBrowserShell)
        return false;
    if (!nativeBridgeReady) {
        if (name === 'setByodTunnelConfig')
            diagnostics.step('policy_queued', 'queued');
        nativeBridgeQueue.push(message);
        return true;
    }
    window.parent.postMessage(message, 'grips://exam.cs.ac.cn');
    if (name === 'setByodTunnelConfig')
        diagnostics.step('policy_sent');
    return true;
}
class SessionUnauthorizedError extends Error {
    constructor() {
        super('exam session unauthorized');
        this.name = 'SessionUnauthorizedError';
    }
}
function clearNativeExamState() {
    sendNativeMessage('clearByodTunnelConfig');
    sendNativeMessage('setByodFullscreen', [false]);
}
function setNativeFullscreen(required, locked) {
    if (!sendNativeMessage('setByodFullscreen', [required, required && locked]) && required)
        throw new Error('BYOD fullscreen control is unavailable');
}
function sourceOrigin(config) {
    const value = config.exam.source_origin;
    if (!value)
        throw new Error('exam source origin is missing');
    const result = new URL(value);
    if (result.protocol !== 'https:' || !result.hostname || result.username ||
        result.password || result.pathname !== '/' && result.pathname !== '') {
        throw new Error('exam source origin is invalid');
    }
    return result;
}
function sourcePage(config) {
    const value = config.exam.source_url || config.exam.source_origin;
    if (!value)
        throw new Error('exam source page is missing');
    const result = new URL(value);
    if (result.protocol !== 'https:' || !result.hostname || result.username ||
        result.password || result.hash) {
        throw new Error('exam source page is invalid');
    }
    return result;
}
function endpointAddress(config) {
    const value = config.tunnel?.endpoint;
    if (!value || config.tunnel?.protocol !== 'vless' ||
        config.tunnel.transport !== 'xhttp' || config.tunnel.mode !== 'packet-up' ||
        config.tunnel.encryption !== 'none')
        throw new Error('exam VLESS/XHTTP configuration is invalid');
    const endpoint = new URL(value);
    const port = Number(endpoint.port || 443);
    if (endpoint.protocol !== 'https:' || endpoint.host !== new URL(serviceOrigin).host ||
        endpoint.pathname !== '/v1/xhttp/' || endpoint.username || endpoint.password ||
        endpoint.search || endpoint.hash || !Number.isInteger(port) || port < 1 || port > 65535)
        throw new Error('exam tunnel endpoint is invalid');
    return { host: endpoint.hostname, port };
}
function allowedOrigins(config) {
    const document = config.policy.document || {};
    const result = new Set(document.allowed_origins || []);
    for (const origin of document.navigation?.allowed_origins || [])
        result.add(origin);
    return [...result].filter((origin) => /^https?:\/\/[^/?#]+$/.test(origin));
}
async function activateTunnel(config, sessionID, token) {
    const path = config.tunnel?.ticket_path?.replace('{session_id}', encodeURIComponent(sessionID)) ||
        `/v1/sessions/${encodeURIComponent(sessionID)}/tunnel-ticket`;
    const response = await controlRequest('ticket', new URL(path, serviceOrigin), {
        method: 'POST', credentials: 'include',
        headers: { 'Authorization': `Bearer ${token}` },
    });
    if (response.status === 401)
        throw new SessionUnauthorizedError();
    if (!response.ok)
        throw new Error(`exam tunnel ticket rejected (${response.status})`);
    const ticket = await readControlJSON('ticket', response);
    if (ticket.protocol !== 'vless' || !ticket.endpoint_id ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(ticket.ticket || '')) {
        diagnostics.fail('ticket', 'invalid_ticket');
        throw new Error('exam VLESS credential is invalid');
    }
    diagnostics.step('ticket');
    let endpoint;
    try {
        endpoint = endpointAddress(config);
    }
    catch (error) {
        diagnostics.fail('config', 'invalid_config');
        throw error;
    }
    if (!sendNativeMessage('setByodTunnelConfig', [{
            sourceHost: config.exam.source_host || sourceOrigin(config).hostname,
            tunnelHosts: config.policy.document?.tunnel_hosts || [],
            proxyHost: endpoint.host,
            proxyPort: endpoint.port,
            endpointId: ticket.endpoint_id,
            ticket: ticket.ticket,
            ...diagnostics.nativeConfig(),
            auditSessionId: sessionID,
            auditToken: token,
            allowedOrigins: allowedOrigins(config),
            // The source page replaces this grips:// document, so the browser-side
            // countdown cannot remain responsible for ending the exam. Pass the
            // server's deadline to the native observer, which keeps enforcing the
            // policy after the source navigation and clears it at ends_at.
            examEndsAtMs: config.exam.ends_at ? Date.parse(config.exam.ends_at) : 0,
        }])) {
        diagnostics.fail('bridge', 'unavailable');
        throw new Error('BYOD network control is unavailable');
    }
    const browser = config.policy.document?.browser;
    setNativeFullscreen(browser?.require_fullscreen === true, browser?.lock_fullscreen === true);
}
function clearTimers() {
    if (heartbeatTimer !== undefined)
        window.clearInterval(heartbeatTimer);
    if (countdownTimer !== undefined)
        window.clearInterval(countdownTimer);
    if (startPollTimer !== undefined)
        window.clearInterval(startPollTimer);
    heartbeatTimer = undefined;
    countdownTimer = undefined;
    startPollTimer = undefined;
}
function clearLocalSession() {
    diagnostics.stop();
    localStorage.removeItem(storageToken);
    localStorage.removeItem(storageSession);
    localStorage.removeItem(storageExam);
    currentSessionID = '';
}
function showEntry() {
    clearTimers();
    clearNativeExamState();
    accountCSRF = '';
    logout.hidden = true;
    currentConfig = undefined;
    launch.onclick = end.onclick = null;
    targetElement.textContent = scheduleElement.textContent = countdownElement.textContent = '';
    title.textContent = 'Sign in to BYOD exams';
    message.textContent = 'Sign in with Connect to see the exams assigned to you.';
    entrySection.hidden = false;
    targetSection.hidden = true;
    scheduleSection.hidden = true;
    errorElement.hidden = true;
    launch.hidden = true;
    end.hidden = true;
    status.textContent = 'Normal browser mode';
    entryError.hidden = true;
    login.hidden = false;
    login.textContent = 'Sign in with Connect';
    examList.hidden = true;
    examList.replaceChildren();
}
function returnToEntry(messageText = 'The exam session expired. Sign in with Connect again to choose an exam.') {
    clearLocalSession();
    const url = new URL(window.location.href);
    url.search = '';
    url.hash = '';
    window.history.replaceState({}, '', url.toString());
    showEntry();
    entryError.textContent = messageText;
    entryError.hidden = !messageText;
}
async function signOut() {
    if (logout.hidden || logout.disabled || !accountCSRF)
        return;
    logout.disabled = true;
    logout.textContent = 'Signing out…';
    examList.inert = true;
    launch.disabled = true;
    try {
        const response = await fetch('/auth/logout', {
            method: 'POST', credentials: 'same-origin', redirect: 'error', cache: 'no-store',
            headers: { 'X-CSRF-Token': accountCSRF }, signal: AbortSignal.timeout(10000),
        });
        // An expired account is already signed out. Never submit an exam here.
        if (response.status !== 204 && response.status !== 401)
            throw new Error('logout failed');
        returnToEntry('');
        status.textContent = 'Signed out';
        login.focus();
    }
    catch {
        status.textContent = 'Could not sign out. Please try again.';
    }
    finally {
        logout.textContent = 'Sign out';
        logout.disabled = false;
        examList.inert = false;
        launch.disabled = false;
    }
}
function showInvalidLink(text = 'The browser did not start an exam session and remains in normal mode.') {
    clearTimers();
    clearNativeExamState();
    title.textContent = 'Exam unavailable';
    message.textContent = text;
    entrySection.hidden = true;
    targetSection.hidden = true;
    scheduleSection.hidden = true;
    errorElement.hidden = false;
    launch.hidden = true;
    end.hidden = true;
    status.textContent = 'No exam restrictions are active';
    login.hidden = true;
    logout.hidden = true;
    examList.hidden = true;
}
function showEnded(text = 'The exam is complete. This student cannot enter it again.') {
    clearLocalSession();
    showInvalidLink(text);
    title.textContent = 'Exam completed';
    // A native return after submission loads a fresh document without /auth/me.
    if (accountCSRF) {
        logout.hidden = false;
    }
    else {
        void fetch('/auth/me', { credentials: 'same-origin', cache: 'no-store',
            redirect: 'error', signal: AbortSignal.timeout(5000) })
            .then(response => response.ok ? response.json() : null)
            .then(account => {
            if (typeof account?.csrf_token === 'string' && account.csrf_token) {
                accountCSRF = account.csrf_token;
                diagnostics.submissionAccount(account);
                logout.hidden = false;
            }
        }).catch(() => { });
    }
}
function examId(target) {
    return target.pathname.split('/').filter(Boolean)[0] || '';
}
function configURL(target) {
    const url = new URL(target.origin);
    url.pathname = target.pathname.replace(/\/$/, '') + '/.well-known/byod-configuration';
    return url;
}
function returnURI(target) {
    if (embeddedInBrowserShell && target) {
        return `grips://exam.cs.ac.cn/?target=${encodeURIComponent(target.href)}`;
    }
    const url = new URL(window.location.href);
    url.searchParams.delete('session_id');
    return url.toString();
}
function formatTime(value) {
    if (!value)
        return 'not set';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? 'not set' : date.toLocaleString();
}
function examName(config) {
    const name = config.exam.name?.trim();
    return name || `#${config.exam.hashtag || config.exam.id}`;
}
function updateCountdown(deadline, prefix) {
    if (!deadline) {
        countdownElement.textContent = '';
        return;
    }
    const remaining = new Date(deadline).getTime() - Date.now();
    if (remaining <= 0) {
        countdownElement.textContent = prefix === 'Starts in' ? 'Starting…' : 'Time is up';
        return;
    }
    const totalSeconds = Math.floor(remaining / 1000);
    const hours = Math.floor(totalSeconds / 3600);
    const minutes = Math.floor((totalSeconds % 3600) / 60);
    const seconds = totalSeconds % 60;
    countdownElement.textContent = `${prefix} ${hours}h ${minutes}m ${seconds}s`;
}
async function completeCurrent(reason = 'manual') {
    const config = currentConfig;
    if (!config || !currentSessionID)
        return false;
    const token = localStorage.getItem(storageToken) || '';
    const began = performance.now();
    try {
        const response = await controlRequest('complete', new URL(`/v1/exams/${config.exam.id}/complete`, serviceOrigin), {
            method: 'POST',
            credentials: 'include',
            headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
            body: JSON.stringify({ reason }),
        });
        if (response.status === 401) {
            returnToEntry();
            return false;
        }
        if (!response.ok && response.status !== 410)
            return false;
        if (response.ok)
            diagnostics.submitted(currentSessionID, performance.now() - began);
    }
    catch {
        return false;
    }
    showEnded(reason === 'manual' ? 'Exam submitted. This student cannot enter it again.' :
        'The exam end time was reached. This student cannot enter it again.');
    return true;
}
async function reportViolation(examOrigin, sessionId, token, type) {
    if (!sessionId || !token)
        return;
    await fetch(new URL(`/v1/sessions/${sessionId}/violations`, examOrigin), {
        method: 'POST', credentials: 'include',
        headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ type }),
    });
}
function showWaiting(target, config, sessionID) {
    title.textContent = examName(config);
    message.textContent = 'Identity verified. The exam will unlock at the scheduled start time.';
    targetElement.textContent = target.href;
    targetSection.hidden = false;
    scheduleSection.hidden = false;
    scheduleElement.textContent = `Starts: ${formatTime(config.exam.starts_at)} · Ends: ${formatTime(config.exam.ends_at)}`;
    entrySection.hidden = true;
    errorElement.hidden = true;
    launch.hidden = true;
    end.hidden = true;
    status.textContent = `Authenticated session ${sessionID.slice(0, 8)}`;
    updateCountdown(config.exam.starts_at, 'Starts in');
    countdownTimer = window.setInterval(() => updateCountdown(config.exam.starts_at, 'Starts in'), 1000);
    startPollTimer = window.setInterval(() => {
        if (!config.exam.starts_at || Date.parse(config.exam.starts_at) <= Date.now()) {
            showConfirm(target, config, sessionID);
        }
    }, 1000);
}
function showConfirm(target, config, sessionID) {
    clearTimers();
    title.textContent = examName(config);
    message.textContent = 'The exam is open. Confirm to start your attempt and enter the exam.';
    targetElement.textContent = target.href;
    targetSection.hidden = false;
    scheduleSection.hidden = false;
    scheduleElement.textContent = `Ends: ${formatTime(config.exam.ends_at)}`;
    entrySection.hidden = true;
    errorElement.hidden = true;
    launch.hidden = false;
    launch.textContent = 'Confirm and enter exam';
    end.hidden = true;
    status.textContent = `Authenticated session ${sessionID.slice(0, 8)}`;
    currentConfig = config;
    currentSessionID = sessionID;
    launch.onclick = () => void startExam(target, config, sessionID);
}
function showReady(target, config, sessionID) {
    clearTimers();
    logout.hidden = true;
    title.textContent = examName(config);
    message.textContent = 'The signed exam policy is active. Submit when you finish.';
    targetElement.textContent = target.href;
    targetSection.hidden = false;
    scheduleSection.hidden = false;
    scheduleElement.textContent = `Ends: ${formatTime(config.exam.ends_at)}`;
    entrySection.hidden = true;
    errorElement.hidden = true;
    launch.hidden = false;
    launch.textContent = 'Open exam';
    end.hidden = false;
    status.textContent = `Active session ${sessionID.slice(0, 8)}`;
    currentConfig = config;
    currentSessionID = sessionID;
    const token = localStorage.getItem(storageToken) || '';
    const configuredHeartbeat = config.policy.document?.session?.heartbeat_seconds ?? 15;
    const heartbeatMs = Math.max(5000, Math.min(300000, configuredHeartbeat * 1000));
    heartbeatTimer = window.setInterval(async () => {
        try {
            const response = await controlRequest('heartbeat', new URL(`/v1/sessions/${sessionID}/heartbeat`, serviceOrigin), {
                method: 'POST', credentials: 'include',
                headers: { 'Authorization': `Bearer ${token}` },
            });
            if (response.status === 410) {
                showEnded('The exam end time was reached. This student cannot enter it again.');
                return;
            }
            if (response.status === 401) {
                returnToEntry();
                return;
            }
            if (!response.ok)
                throw new Error('heartbeat rejected');
            const state = await readControlJSON('heartbeat', response);
            if (state.state === 'ended') {
                returnToEntry('This session has ended. Sign in again to view available exams.');
                return;
            }
            if (state.state === 'suspended') {
                showInvalidLink('The exam session was suspended. Contact the proctor.');
            }
        }
        catch {
            status.textContent = 'Exam service heartbeat failed';
        }
    }, heartbeatMs);
    if (config.exam.ends_at) {
        countdownTimer = window.setInterval(() => {
            updateCountdown(config.exam.ends_at, 'Time remaining');
            if (new Date(config.exam.ends_at).getTime() <= Date.now()) {
                void completeCurrent('timeout');
            }
        }, 1000);
        updateCountdown(config.exam.ends_at, 'Time remaining');
    }
    launch.onclick = () => {
        diagnostics.step('open_exam');
        const destination = sourcePage(config);
        if (embeddedInBrowserShell)
            window.top.location.href = destination.href;
        else
            window.location.href = destination.href;
    };
    end.onclick = () => void completeCurrent('manual');
}
async function startExam(target, config, sessionID) {
    const token = localStorage.getItem(storageToken) || '';
    logout.disabled = true;
    launch.disabled = true;
    status.textContent = 'Starting exam…';
    const began = performance.now();
    try {
        const response = await controlRequest('start', new URL(`/v1/sessions/${sessionID}/start`, serviceOrigin), {
            method: 'POST', credentials: 'include',
            headers: { 'Authorization': `Bearer ${token}` },
        });
        if (response.status === 401)
            throw new SessionUnauthorizedError();
        if (response.ok) {
            // The server already accepted this attempt. Malformed metadata
            // should never prevent ticket recovery or issue a second start.
            const started = await readControlJSON('start', response).catch(() => null);
            if (started?.state === 'active' && started.session_id === sessionID)
                diagnostics.step('start');
            else if (started)
                diagnostics.fail('start', 'invalid_response');
            const ticketAt = performance.now();
            await activateTunnel(config, sessionID, token);
            if (started?.state === 'active' && started.session_id === sessionID)
                diagnostics.measure('start', began, ticketAt, performance.now());
            showReady(target, config, sessionID);
            return;
        }
        if (response.status === 409) {
            const conflict = await readControlJSON('start', response).catch(() => ({}));
            if (conflict.state === 'active') {
                diagnostics.step('start', 'recovered');
                // Older replicas may return a conflict after another start request
                // already activated the same attempt. Recover without asking the
                // student to authenticate again.
                const ticketAt = performance.now();
                await activateTunnel(config, sessionID, token);
                diagnostics.measure('start', began, ticketAt, performance.now());
                showReady(target, config, sessionID);
            }
            else if (conflict.error === 'exam_not_started') {
                diagnostics.step('start', 'waiting');
                showWaiting(target, config, sessionID);
            }
            else {
                returnToEntry('The exam session is no longer authenticated. Sign in again.');
            }
            return;
        }
        if (response.status === 410) {
            showEnded('The exam has ended. This student cannot enter it again.');
        }
    }
    catch (error) {
        if (error instanceof SessionUnauthorizedError) {
            returnToEntry();
            return;
        }
        const detail = error instanceof Error ? `: ${error.message}` : '';
        status.textContent = `Unable to start the exam${detail}`;
    }
    finally {
        launch.disabled = false;
        logout.disabled = false;
    }
}
async function bootstrap(target) {
    const id = examId(target);
    if (!id || target.protocol !== 'https:' || target.hostname !== 'exam.cs.ac.cn' || target.port) {
        showInvalidLink();
        return;
    }
    const configResponse = await controlRequest('config', configURL(target), { credentials: 'include' });
    if (configResponse.status === 410) {
        showEnded('This exam has ended.');
        return;
    }
    if (!configResponse.ok)
        throw new Error('exam configuration fetch failed');
    const config = await readControlJSON('config', configResponse);
    if (config.exam?.id !== id || config.exam.origin !== target.origin ||
        !config.policy?.signature || !config.policy.key_id ||
        config.policy.document?.exam_id !== id) {
        diagnostics.fail('config', 'invalid_config');
        throw new Error('invalid exam configuration');
    }
    diagnostics.step('config');
    currentConfig = config;
    const pageURL = new URL(window.location.href);
    const existingSession = pageURL.searchParams.get('session_id') ||
        (localStorage.getItem(storageExam) === id ? localStorage.getItem(storageSession) : null);
    const existingToken = localStorage.getItem(storageToken);
    if (!existingSession || !existingToken) {
        const createAt = performance.now();
        const response = await controlRequest('session_create', new URL('/v1/sessions', serviceOrigin), {
            method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ exam_id: id, return_uri: returnURI(target) }),
        });
        if (response.status === 410) {
            showEnded('This student has already completed the exam.');
            return;
        }
        if (!response.ok)
            throw new Error('exam session creation failed');
        const created = await readControlJSON('session_create', response);
        currentSessionID = created.session_id;
        diagnostics.measure('session_create', createAt, performance.now());
        localStorage.setItem(storageSession, created.session_id);
        localStorage.setItem(storageToken, created.browser_token);
        localStorage.setItem(storageExam, id);
        if (embeddedInBrowserShell)
            window.top.location.href = created.authorization_url;
        else
            window.location.href = created.authorization_url;
        return;
    }
    currentSessionID = existingSession;
    const stateResponse = await controlRequest('session_restore', new URL(`/v1/sessions/${existingSession}`, serviceOrigin), {
        headers: { 'Authorization': `Bearer ${existingToken}` }, credentials: 'include',
    });
    // A previous OIDC attempt may have left a pending session or an expired
    // browser token in this profile. Do not surface that as an invalid trusted
    // link: discard the stale local session and start a fresh attempt once.
    if (stateResponse.status === 401) {
        clearLocalSession();
        returnToEntry('The previous exam session expired. Sign in with Connect again.');
        return;
    }
    if (stateResponse.status === 410) {
        showEnded('The exam has ended or was already submitted.');
        return;
    }
    if (!stateResponse.ok)
        throw new Error('exam session lookup failed');
    const state = await readControlJSON('session_restore', stateResponse);
    if (state.state === 'ended') {
        returnToEntry('The previous session has ended. Sign in again to view available exams.');
        return;
    }
    if (state.state === 'active') {
        await activateTunnel(config, existingSession, existingToken);
        showReady(target, config, existingSession);
        return;
    }
    if (state.state !== 'authenticated') {
        returnToEntry('Connect authentication did not complete. Sign in again to choose an exam.');
        return;
    }
    else {
        // The authenticated landing page never starts the attempt implicitly.
        // The student must explicitly confirm after the schedule is available.
        if (config.exam.starts_at && Date.parse(config.exam.starts_at) > Date.now())
            showWaiting(target, config, existingSession);
        else
            showConfirm(target, config, existingSession);
    }
}
function beginConnectLogin() {
    diagnostics.rememberLogin();
    diagnostics.stop();
    const destination = embeddedInBrowserShell ?
        'grips://exam.cs.ac.cn/?auth=1' : `${serviceOrigin}/?auth=1`;
    const authorizationURL = `${serviceOrigin}/auth/login?return_to=${encodeURIComponent(destination)}` +
        (diagnostics.tracing('login') ? '&trace=1' : '');
    if (embeddedInBrowserShell)
        window.top.location.href = authorizationURL;
    else
        window.location.href = authorizationURL;
}
function examLabel(exam) {
    if (exam.completed || exam.state === 'ended')
        return 'Exam ended';
    if (exam.starts_at && Date.parse(exam.starts_at) > Date.now())
        return 'Scheduled exam';
    return 'Available exam';
}
function showExamChoices(exams) {
    clearTimers();
    clearNativeExamState();
    title.textContent = exams.length ? 'Choose an exam' : 'Your exams';
    message.textContent = exams.length ? 'Select one of the exams assigned to your Connect account.' : '';
    entrySection.hidden = false;
    targetSection.hidden = true;
    scheduleSection.hidden = true;
    errorElement.hidden = true;
    launch.hidden = true;
    end.hidden = true;
    login.hidden = true;
    examList.hidden = false;
    examList.replaceChildren();
    if (!exams.length) {
        entryError.textContent = '暂无可用考试';
        entryError.hidden = false;
        status.textContent = 'Signed in';
        return;
    }
    entryError.hidden = true;
    for (const exam of exams) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'exam-choice';
        button.disabled = exam.completed || exam.state === 'ended';
        const titleNode = document.createElement('strong');
        titleNode.textContent = exam.name;
        const detail = document.createElement('small');
        detail.textContent = `#${exam.hashtag} · ${examLabel(exam)} · starts ${formatTime(exam.starts_at)} · ends ${formatTime(exam.ends_at)}`;
        button.append(titleNode, detail);
        button.onclick = () => void selectExam(exam);
        examList.append(button);
    }
    status.textContent = 'Signed in';
}
async function loadAvailableExams() {
    const began = performance.now();
    entryError.hidden = true;
    login.disabled = true;
    try {
        const me = await controlRequest('account_lookup', new URL('/auth/me', serviceOrigin), { credentials: 'include' });
        if (me.status === 401) {
            showEntry();
            entryError.textContent = 'Sign in with Connect to view your exams.';
            entryError.hidden = false;
            return;
        }
        if (!me.ok)
            throw new Error('account lookup failed');
        const account = await readControlJSON('account_lookup', me);
        accountCSRF = account.csrf_token;
        title.textContent = 'Your exams';
        message.textContent = '';
        login.hidden = true;
        status.textContent = 'Signed in';
        diagnostics.account(account);
        const listed = performance.now();
        const response = await controlRequest('exam_list', new URL('/v1/exams/available', serviceOrigin), { credentials: 'include' });
        if (response.status === 401) {
            showEntry();
            entryError.textContent = 'Your Connect login has expired. Sign in again.';
            entryError.hidden = false;
            return;
        }
        if (!response.ok)
            throw new Error('exam list failed');
        showExamChoices(await readControlJSON('exam_list', response));
        diagnostics.measure('exam_list', began, listed, performance.now());
    }
    catch {
        entryError.textContent = '暂无可用考试';
        entryError.hidden = false;
    }
    finally {
        login.disabled = false;
        logout.hidden = !accountCSRF;
    }
}
async function selectExam(exam) {
    if (logout.disabled)
        return;
    logout.disabled = true;
    const target = new URL(`${serviceOrigin}/${encodeURIComponent(exam.id)}`);
    const url = new URL(window.location.href);
    url.search = '';
    url.searchParams.set('target', target.href);
    window.history.replaceState({}, '', url.toString());
    login.disabled = true;
    entryError.hidden = true;
    try {
        const createAt = performance.now();
        const response = await controlRequest('session_create', new URL('/v1/sessions', serviceOrigin), {
            method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ exam_id: exam.id, return_uri: embeddedInBrowserShell ?
                    `grips://exam.cs.ac.cn/?target=${encodeURIComponent(target.href)}` : url.toString() }),
        });
        if (response.status === 401) {
            showEntry();
            entryError.textContent = 'Your Connect login has expired. Sign in again.';
            entryError.hidden = false;
            return;
        }
        if (response.status === 410) {
            showEnded('This exam has ended or was already submitted.');
            return;
        }
        if (response.status === 403) {
            showExamChoices([]);
            entryError.textContent = 'You are not allowed to enter this exam.';
            entryError.hidden = false;
            return;
        }
        if (!response.ok)
            throw new Error('exam session creation failed');
        const created = await readControlJSON('session_create', response);
        currentSessionID = created.session_id;
        diagnostics.measure('session_create', createAt, performance.now());
        localStorage.setItem(storageSession, created.session_id);
        localStorage.setItem(storageToken, created.browser_token);
        localStorage.setItem(storageExam, exam.id);
        url.searchParams.set('session_id', created.session_id);
        window.history.replaceState({}, '', url.toString());
        if (created.authorization_url) {
            if (embeddedInBrowserShell)
                window.top.location.href = created.authorization_url;
            else
                window.location.href = created.authorization_url;
            return;
        }
        await bootstrap(target);
    }
    catch (error) {
        if (error instanceof SessionUnauthorizedError) {
            returnToEntry();
            return;
        }
        entryError.textContent = 'Unable to start the exam session.';
        entryError.hidden = false;
    }
    finally {
        login.disabled = false;
        logout.disabled = false;
    }
}
login.onclick = () => beginConnectLogin();
logout.onclick = () => signOut();
// The HTTPS shell must be embedded by the browser-owned Grips document. If a
// stale OIDC return URI or a bookmarked HTTPS URL lands here top-level, native
// tunnel/fullscreen controls are unavailable; return to the shell before
// creating or starting a session.
const directHTTPSExamShell = !embeddedInBrowserShell &&
    window.location.protocol === 'https:' &&
    window.location.hostname === 'exam.cs.ac.cn' &&
    !window.location.port;
if (directHTTPSExamShell) {
    showInvalidLink('Open grips://exam.cs.ac.cn in BYOD Browser to start or resume this exam.');
}
else {
    const params = new URLSearchParams(window.location.search);
    const targetValue = params.get('target');
    const action = params.get('action');
    const violation = params.get('violation');
    if (action === 'complete') {
        const actionExamID = params.get('exam_id') || localStorage.getItem(storageExam) || '';
        currentSessionID = localStorage.getItem(storageSession) || '';
        if (actionExamID && currentSessionID) {
            currentConfig = { exam: { id: actionExamID, origin: serviceOrigin, proxy_origin: serviceOrigin, unlock_path: '' }, oidc: { authorization_endpoint: '' }, policy: { alg: '', key_id: '', document: {}, signature: '' } };
            void completeCurrent('manual');
        }
        else {
            showEnded('There is no active exam session to submit.');
        }
    }
    else if (violation === 'background') {
        const sessionID = localStorage.getItem(storageSession) || '';
        const token = localStorage.getItem(storageToken) || '';
        if (targetValue) {
            try {
                const target = new URL(targetValue);
                void reportViolation(target.origin, sessionID, token, 'background');
            }
            catch { /* keep the browser in the safe error state */ }
        }
        showInvalidLink('The exam was suspended because the browser moved to the background. Contact the proctor.');
    }
    else if (params.has('ended')) {
        showEnded('The exam was submitted. This student cannot enter it again.');
    }
    else if (params.get('auth') === '1' && !targetValue) {
        void loadAvailableExams();
    }
    else if (!targetValue || params.has('error')) {
        void loadAvailableExams();
    }
    else {
        try {
            void bootstrap(new URL(targetValue)).catch((error) => {
                if (error instanceof SessionUnauthorizedError) {
                    returnToEntry();
                }
                else {
                    showInvalidLink(String(error));
                }
            });
        }
        catch {
            showInvalidLink();
        }
    }
}
export {};

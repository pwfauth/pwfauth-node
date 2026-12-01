// 1.5.1: every reply has a size limit, and only a success keeps the heartbeat going
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { CryptoEnvelope, PwfClient, PwfHttpError, PwfSecurityError, PwfErrorCodes, VERSION, signReply } from './clientUnderTest.js';

const SECRET = 'c'.repeat(64);
const MB = 1024 * 1024;
const env = new CryptoEnvelope(SECRET);
const tooLarge = (e) => e instanceof PwfSecurityError && /too large/.test(e.message);

const okLogin = {
    success: true, message: 'License activated successfully!', session_id: 'sess-1',
    user: {
        license_key: 'AAAAA-BBBBB-CCCCC-DDDDD', key_type: 'days', duration: 30, hwid: 'H1',
        activated_at: '2026-08-02T12:00:00Z', expires_at: '2026-09-01T12:00:00Z',
        days_remaining: 30, status: 'active',
    },
    heartbeat_interval: 30,
};
const unknown = { json: { success: false, error_code: 'SOME_NEW_CODE', message: 'Something new' } };
const rateLimited = { json: { success: false, error_code: 'RATE_LIMITED', message: 'Slow down' } };

/**
 * A real HTTP server. The handler returns { status, json, plain } for a normal reply, { raw } for bytes sent as they
 * are (signed like any reply, with a Content-Length), or { stream: n } for n bytes in 64 KB pieces with no
 * Content-Length, sent only as fast as the client reads them. `sent.bytes` counts what a stream got out
 */
async function withServer(handler, fn) {
    const sent = { bytes: 0 };
    const server = createServer((req, res) => {
        res.on('error', () => {});
        let body = '';
        req.on('data', (c) => { body += c; });
        req.on('end', () => {
            const decoded = body && CryptoEnvelope.looksLikeEnvelope(body) ? JSON.parse(env.decrypt(body)) : (body ? JSON.parse(body) : {});
            const out = handler({ path: req.url, body: decoded });
            const status = out.status ?? 200;
            if (out.stream) {
                res.writeHead(status, { 'Content-Type': 'application/json', 'X-PWF-Signature': 'AAAA' });
                const piece = Buffer.alloc(64 * 1024, 0x61);
                const pump = () => {
                    while (sent.bytes < out.stream && !res.destroyed) {
                        sent.bytes += piece.length;
                        if (!res.write(piece)) { res.once('drain', pump); return; }
                    }
                    res.end();
                };
                pump();
                return;
            }
            const reply = out.raw ?? (out.plain ? JSON.stringify(out.json) : env.encrypt(JSON.stringify(out.json)));
            res.writeHead(status, { 'Content-Type': 'application/json', 'X-PWF-Signature': signReply(req, body, status, reply) });
            res.end(reply);
        });
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    try {
        return await fn({ baseUrl: `http://127.0.0.1:${server.address().port}`, sent });
    } finally {
        server.closeAllConnections?.();
        await new Promise((r) => server.close(r));
    }
}

/** Signs in, answers beat n with beat(n), and resolves with the sessionEnded event (null if none came) and the count */
async function runBeats(beat, options = {}, waitMs = 3000) {
    let beats = 0;
    return withServer(({ path }) => {
        if (path === '/api/auth/login.php') return { json: okLogin };
        beats++;
        return beat(beats);
    }, async ({ baseUrl }) => {
        const c = new PwfClient({ appSecret: SECRET, baseUrl, hardwareId: 'H1', ...options });
        await c.login('K');
        c.heartbeatIntervalSeconds = 0.02;
        const ended = new Promise((r) => c.once('sessionEnded', r));
        c.startHeartbeat();
        const e = await Promise.race([ended, new Promise((r) => setTimeout(() => r(null), waitMs))]);
        c.stopHeartbeat();
        return { e, beats, signedIn: c.isSignedIn, addons: c.addons };
    });
}

test('VERSION is 1.5.1', () => {
    assert.equal(VERSION, '1.5.1');
});

// ── the size limit ──

test('a reply over 4 MB is refused from its Content-Length, even with a valid signature', async () => {
    await withServer(() => ({ raw: Buffer.alloc(4 * MB + 1, 0x61) }), async ({ baseUrl }) => {
        const c = new PwfClient({ appSecret: SECRET, baseUrl, hardwareId: 'H1' });
        await assert.rejects(c.getAppInfo(), tooLarge);
    });
});

test('a reply of exactly 4 MB is read (and then judged as any reply)', async () => {
    await withServer(() => ({ raw: Buffer.alloc(4 * MB, 0x61) }), async ({ baseUrl }) => {
        const c = new PwfClient({ appSecret: SECRET, baseUrl, hardwareId: 'H1' });
        await assert.rejects(c.getAppInfo(), (e) => e instanceof PwfHttpError && /non-JSON/.test(e.message));
    });
});

test('a reply that streams past 4 MB with no Content-Length is refused and the rest never downloaded', async () => {
    await withServer(() => ({ stream: 64 * MB }), async ({ baseUrl, sent }) => {
        const c = new PwfClient({ appSecret: SECRET, baseUrl, hardwareId: 'H1' });
        await assert.rejects(c.getAppInfo(), tooLarge);
        await new Promise((r) => setTimeout(r, 150));
        assert.ok(sent.bytes < 32 * MB, `the server got ${sent.bytes} bytes out`);
    });
});

test('a protected file of several MB comes through: resource.php has its own 24 MB limit', async () => {
    const file = randomBytes(6 * MB);
    await withServer(({ path }) => (path === '/api/auth/login.php' ? { json: okLogin } : {
        json: { success: true, name: 'big.pak', data: file.toString('base64'), sha256: createHash('sha256').update(file).digest('hex') },
    }), async ({ baseUrl }) => {
        const c = new PwfClient({ appSecret: SECRET, baseUrl, hardwareId: 'H1' });
        await c.login('K');
        const got = await c.getResource('big.pak');
        assert.ok(got.equals(file));
    });
});

test('a resource reply over 24 MB is refused', async () => {
    await withServer(({ path }) => (path === '/api/auth/login.php' ? { json: okLogin } : { raw: Buffer.alloc(24 * MB + 1, 0x61) }),
        async ({ baseUrl }) => {
            const c = new PwfClient({ appSecret: SECRET, baseUrl, hardwareId: 'H1' });
            await c.login('K');
            await assert.rejects(c.getResource('big.pak'), tooLarge);
        });
});

// ── the heartbeat: only a success is an answer ──

test('an encrypted failure the client does not know ends the session after maxHeartbeatFailures beats', async () => {
    const r = await runBeats(() => unknown);
    assert.equal(r.e?.errorCode, PwfErrorCodes.NETWORK_LOST);
    assert.equal(r.beats, 3);
    assert.equal(r.signedIn, false);
});

test('an encrypted server error with no code counts the same', async () => {
    const r = await runBeats(() => ({ status: 500, json: { success: false, message: 'Something went wrong. Please try again' } }));
    assert.equal(r.e?.errorCode, PwfErrorCodes.NETWORK_LOST);
    assert.equal(r.beats, 3);
});

test('a success in between starts the count over, and its add-ons are taken', async () => {
    const ok = { json: { success: true, message: 'Heartbeat received', addons: [{ code: 'night_city', name: 'Night City', lifetime: true }] } };
    const r = await runBeats((n) => (n % 3 === 0 ? ok : unknown), {}, 700);
    assert.equal(r.e, null, 'two unknown failures and a success, over and over, is a live session');
    assert.ok(r.beats >= 9, `only ${r.beats} beats`);
    assert.equal(r.signedIn, true);
    assert.deepEqual(r.addons.map((a) => a.code), ['night_city']);
});

test('an encrypted RATE_LIMITED failure uses the rate-limit budget', async () => {
    const r = await runBeats(() => rateLimited, { maxHeartbeatFailures: 2, maxRateLimitedBeats: 4 });
    assert.equal(r.e?.errorCode, PwfErrorCodes.NETWORK_LOST);
    assert.equal(r.beats, 4);
});

test('unknown failures and rate limits never reset each other', async () => {
    const r = await runBeats((n) => (n % 2 ? unknown : rateLimited), { maxHeartbeatFailures: 3, maxRateLimitedBeats: 10 });
    assert.equal(r.e?.errorCode, PwfErrorCodes.NETWORK_LOST);
    assert.equal(r.beats, 5);
});

test('a session-ending code still ends the session on the first beat', async () => {
    const r = await runBeats(() => ({ json: { success: false, error_code: 'BANNED', message: 'Your license key has been banned' } }));
    assert.equal(r.e?.errorCode, PwfErrorCodes.BANNED);
    assert.equal(r.beats, 1);
});

test('a heartbeat reply that is too large counts as a beat without an answer', async () => {
    const r = await runBeats(() => ({ raw: Buffer.alloc(4 * MB + 1, 0x61) }));
    assert.equal(r.e?.errorCode, PwfErrorCodes.NETWORK_LOST);
    assert.equal(r.beats, 3);
});

test('clock refusals and then an encrypted failure end with NETWORK_LOST: the clock was fine on the last beat', async () => {
    const clock = () => ({
        status: 401, plain: true,
        json: { success: false, error_code: 'CRYPTO_ERROR', reason: 'CLOCK_SKEW', server_time: Math.floor(Date.now() / 1000), message: 'Request expired' },
    });
    const r = await runBeats((n) => (n < 3 ? clock() : unknown), { autoCorrectClock: false });
    assert.equal(r.e?.errorCode, PwfErrorCodes.NETWORK_LOST);
    assert.equal(r.beats, 3);
});

// 1.4.0: level with the Python and .NET clients. pwfauth.net when pwfauth.com gives no reply at all, one resend
// on a dropped connection, user variables, add-ons, protected files and the Support ID
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import {
    CryptoEnvelope, PwfClient, PwfError, PwfErrorCodes, PwfHttpError, PwfRefusedError, PwfSecurityError,
    signReply,
} from './clientUnderTest.js';

const SECRET = 'd'.repeat(64);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The transport, with fetch standing in for the network

/** A reply the license server would sign, for the request fetch was given */
function signed(url, init, status, json) {
    const body = typeof json === 'string' ? json : JSON.stringify(json);
    const u = new URL(url);
    const headers = Object.fromEntries(Object.entries(init.headers).map(([k, v]) => [k.toLowerCase(), v]));
    const req = { headers, method: init.method ?? 'GET', url: u.pathname + u.search };
    return new Response(body, { status, headers: { 'Content-Type': 'application/json', 'X-PWF-Signature': signReply(req, init.body ?? '', status, body) } });
}

/** What undici throws when no reply came: TypeError "fetch failed" with the network error as its cause */
function noReply(code, message = code) {
    const e = new TypeError('fetch failed');
    e.cause = Object.assign(new Error(message), code ? { code } : {});
    return e;
}

function hang(init) {
    return new Promise((_, reject) => init.signal.addEventListener('abort',
        () => reject(Object.assign(new Error('This operation was aborted'), { name: 'AbortError' })), { once: true }));
}

const REFUSED = { success: false, error_code: 'INVALID_KEY', message: 'Invalid license key' };

/** A client on the production name whose fetch answers from `answer(url, init, n)` and records every call */
function onNetwork(answer, extra = {}) {
    const calls = [];
    const fetch = async (url, init) => {
        calls.push({ url, nonce: init.headers['X-PWF-Nonce'], body: init.body });
        return answer(url, init, calls.length);
    };
    return { calls, client: new PwfClient({ appSecret: SECRET, hardwareId: 'H1', fetch, ...extra }) };
}

test('a dropped connection is sent once more, the very same request', async () => {
    const { calls, client } = onNetwork((url, init, n) => {
        if (n === 1) throw noReply('ECONNRESET', 'read ECONNRESET');
        return signed(url, init, 200, REFUSED);
    });
    const res = await client.checkKey('K');
    assert.equal(res.errorCode, 'INVALID_KEY');
    assert.equal(calls.length, 2);
    assert.equal(calls[0].url, 'https://pwfauth.com/api/auth/check-key.php');
    assert.deepEqual(calls[1], calls[0]);
});

test('no reply from pwfauth.com twice: the request goes to pwfauth.net, and the client stays there', async () => {
    const { calls, client } = onNetwork((url, init) => {
        if (url.startsWith('https://pwfauth.com/')) throw noReply('ENOTFOUND', 'getaddrinfo ENOTFOUND pwfauth.com');
        return signed(url, init, 200, REFUSED);
    });
    assert.equal((await client.checkKey('K')).errorCode, 'INVALID_KEY');
    assert.deepEqual(calls.map((c) => new URL(c.url).origin), ['https://pwfauth.com', 'https://pwfauth.com', 'https://pwfauth.net']);
    assert.equal(calls[2].nonce, calls[0].nonce);
    await client.getAppInfo();
    assert.equal(new URL(calls[3].url).origin, 'https://pwfauth.net');
    assert.equal(calls.length, 4);
});

test('no reply anywhere: three tries, then PwfHttpError', async () => {
    const { calls, client } = onNetwork(() => { throw noReply('ECONNREFUSED', 'connect ECONNREFUSED'); });
    await assert.rejects(client.getAppInfo(), (e) => e instanceof PwfHttpError && e.status === 0 && /Cannot reach/.test(e.message));
    assert.deepEqual(calls.map((c) => new URL(c.url).origin), ['https://pwfauth.com', 'https://pwfauth.com', 'https://pwfauth.net']);
});

test('a certificate that is not ours goes to pwfauth.net at once', async () => {
    const { calls, client } = onNetwork((url, init) => {
        if (url.startsWith('https://pwfauth.com/')) throw noReply('DEPTH_ZERO_SELF_SIGNED_CERT', 'self-signed certificate');
        return signed(url, init, 200, REFUSED);
    });
    assert.equal((await client.getAppInfo()).errorCode, 'INVALID_KEY');
    assert.deepEqual(calls.map((c) => new URL(c.url).origin), ['https://pwfauth.com', 'https://pwfauth.net']);
});

test('a timeout before any reply goes to pwfauth.net; after a reply it is not sent again', async () => {
    const first = onNetwork((url, init) => (url.startsWith('https://pwfauth.com/') ? hang(init) : signed(url, init, 200, REFUSED)), { timeoutMs: 60 });
    assert.equal((await first.client.getAppInfo()).errorCode, 'INVALID_KEY');
    assert.deepEqual(first.calls.map((c) => new URL(c.url).origin), ['https://pwfauth.com', 'https://pwfauth.net']);

    const later = onNetwork((url, init, n) => (n === 1 ? signed(url, init, 200, REFUSED) : hang(init)), { timeoutMs: 60 });
    await later.client.getAppInfo();
    await assert.rejects(later.client.getAppInfo(), (e) => e instanceof PwfHttpError && /did not respond in time/.test(e.message));
    assert.equal(later.calls.length, 2);
});

test('a reply is never sent again: an error reply, a redirect, a reply that drops while it is read', async () => {
    const limited = onNetwork((url, init) => signed(url, init, 429, { success: false, error_code: 'RATE_LIMITED' }));
    assert.equal((await limited.client.getAppInfo()).errorCode, 'RATE_LIMITED');
    assert.equal(limited.calls.length, 1);

    const redirect = onNetwork(() => { throw noReply(undefined, 'unexpected redirect'); });
    await assert.rejects(redirect.client.getAppInfo(), PwfHttpError);
    assert.equal(redirect.calls.length, 1);

    const dropped = onNetwork(() => new Response(new ReadableStream({ start(c) { c.error(new Error('socket hang up')); } }), { status: 200 }));
    await assert.rejects(dropped.client.getAppInfo(), PwfHttpError);
    assert.equal(dropped.calls.length, 1);
});

test('a request the caller cancelled is not sent again', async () => {
    const { calls, client } = onNetwork((url, init) => hang(init));
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 30);
    await assert.rejects(client.getAppInfo({ signal: controller.signal }), (e) => !(e instanceof PwfHttpError));
    assert.equal(calls.length, 1);
});

test('an origin other than pwfauth.com never falls back to pwfauth.net', async () => {
    const calls = [];
    const fetch = async (url) => { calls.push(url); throw noReply('ECONNREFUSED'); };
    const client = new PwfClient({ appSecret: SECRET, hardwareId: 'H1', baseUrl: 'http://127.0.0.1:9', fetch });
    await assert.rejects(client.getAppInfo(), PwfHttpError);
    assert.deepEqual(calls, ['http://127.0.0.1:9/api/app/info.php', 'http://127.0.0.1:9/api/app/info.php']);
});

// The calls, against a real loopback server

async function withServer(handler, fn) {
    const env = new CryptoEnvelope(SECRET);
    const seen = [];
    const server = createServer((req, res) => {
        let raw = '';
        req.on('data', (c) => { raw += c; });
        req.on('end', () => {
            const body = raw && CryptoEnvelope.looksLikeEnvelope(raw) ? JSON.parse(env.decrypt(raw)) : (raw ? JSON.parse(raw) : {});
            seen.push({ path: req.url, body });
            const out = handler({ path: req.url, body, count: seen.length });
            const payload = JSON.stringify(out.json);
            const reply = out.plain ? payload : env.encrypt(payload);
            res.writeHead(out.status ?? 200, { 'Content-Type': 'application/json', 'X-PWF-Signature': signReply(req, raw, out.status ?? 200, reply) });
            res.end(reply);
        });
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    try {
        return await fn({ baseUrl: `http://127.0.0.1:${server.address().port}`, seen });
    } finally {
        server.closeAllConnections?.();
        await new Promise((r) => server.close(r));
    }
}

const NIGHT = { code: 'night_city', name: 'Night City map pack', lifetime: true, expires_at: null, days_remaining: null };
const PRO = { code: 'pro_mode', name: 'Pro mode', lifetime: false, expires_at: '2026-11-27T10:00:00Z', days_remaining: 30 };
const login = (extra = {}) => ({ json: { success: true, session_id: 's', heartbeat_interval: 30, ...extra } });

/** routes: path -> reply ({json, plain?, status?}) or a function of the request; login answers by default */
function server(routes, fn) {
    return withServer((req) => {
        const r = routes[req.path] ?? (req.path === '/api/auth/login.php' ? login() : { json: { success: true } });
        return typeof r === 'function' ? r(req) : r;
    }, fn);
}

const signedIn = async (baseUrl, extra = {}) => {
    const c = new PwfClient({ appSecret: SECRET, baseUrl, hardwareId: 'H1', ...extra });
    assert.equal((await c.login('K')).success, true);
    return c;
};

test('user variables: set, get, list and delete send the session, action, name and value', async () => {
    await server({
        '/api/auth/var.php': ({ body }) => ({ json: body.action === 'get' ? { success: true, name: body.name, value: body.name === 'theme' ? 'dark' : null }
            : body.action === 'list' ? { success: true, vars: { a: '1', b: 'two' } }
            : body.action === 'delete' ? { success: true, name: body.name, deleted: true } : { success: true, name: body.name } }),
    }, async ({ baseUrl, seen }) => {
        const c = await signedIn(baseUrl);
        await c.setVariable('theme', 'dark');
        assert.deepEqual(seen.at(-1).body, { session_id: 's', action: 'set', name: 'theme', value: 'dark' });
        assert.equal(await c.getVariable('theme'), 'dark');
        assert.deepEqual(seen.at(-1).body, { session_id: 's', action: 'get', name: 'theme' });
        assert.equal(await c.getVariable('never'), null);
        assert.deepEqual(await c.getVariables(), { a: '1', b: 'two' });
        assert.deepEqual(seen.at(-1).body, { session_id: 's', action: 'list' });
        assert.equal(await c.deleteVariable('a'), true);
        assert.deepEqual(seen.at(-1).body, { session_id: 's', action: 'delete', name: 'a' });
        await assert.rejects(c.setVariable('n', 5), TypeError);
        await assert.rejects(c.getVariable(''), TypeError);
    });
});

test('a refused variable call rejects with PwfRefusedError, the code and the message', async () => {
    await server({ '/api/auth/var.php': { json: { success: false, error_code: 'TOO_MANY_VARS', message: 'A customer can have at most 50 variables' } } },
        async ({ baseUrl }) => {
            const c = await signedIn(baseUrl);
            await assert.rejects(c.setVariable('x', 'y'), (e) => e instanceof PwfRefusedError && e instanceof PwfError
                && e.errorCode === 'TOO_MANY_VARS' && /50 variables/.test(e.message) && e.response.success === false);
            const out = new PwfClient({ appSecret: SECRET, baseUrl, hardwareId: 'H1' });
            await assert.rejects(out.getVariable('x'), PwfError);
        });
});

test('sign-in takes the add-ons; hasAddon checks by code', async () => {
    await server({ '/api/auth/login.php': login({ addons: [NIGHT, PRO] }) }, async ({ baseUrl }) => {
        const c = await signedIn(baseUrl);
        assert.deepEqual(c.addons.map((a) => a.code), ['night_city', 'pro_mode']);
        assert.equal(c.hasAddon('night_city'), true);
        assert.equal(c.hasAddon('Night_City'), false);
        assert.equal(c.hasAddon('neon_skins'), false);
        assert.equal(c.addons[0].lifetime, true);
        assert.equal(c.addons[0].expiresAt, null);
        assert.equal(c.addons[1].lifetime, false);
        assert.equal(c.addons[1].expiresAt.toISOString(), '2026-11-27T10:00:00.000Z');
        assert.equal(c.addons[1].daysRemaining, 30);
        assert.throws(() => { c.addons.push(NIGHT); });
    });
});

test('an older server without add-ons leaves the list empty', async () => {
    await server({}, async ({ baseUrl }) => {
        assert.deepEqual((await signedIn(baseUrl)).addons, []);
    });
});

test('redeemAddon sends the session and the key and updates the list; a refusal keeps it', async () => {
    let refuse = false;
    await server({
        '/api/auth/login.php': login({ addons: [PRO] }),
        '/api/auth/redeem-addon.php': () => (refuse
            ? { json: { success: false, error_code: 'ADDON_KEY_USED', message: 'This add-on key has already been used' } }
            : { json: { success: true, message: 'Night City map pack is yours', addon: NIGHT, addons: [PRO, NIGHT] } }),
    }, async ({ baseUrl, seen }) => {
        const c = await signedIn(baseUrl);
        const added = await c.redeemAddon('  ncabc-12345 ');
        assert.deepEqual(seen.at(-1).body, { session_id: 's', addon_key: 'ncabc-12345' });
        assert.equal(added.code, 'night_city');
        assert.equal(c.hasAddon('night_city'), true);
        refuse = true;
        await assert.rejects(c.redeemAddon('USED'), (e) => e instanceof PwfRefusedError
            && e.errorCode === PwfErrorCodes.ADDON_KEY_USED && /already been used/.test(e.message));
        assert.deepEqual(c.addons.map((a) => a.code), ['pro_mode', 'night_city']);
        await assert.rejects(c.redeemAddon('   '), TypeError);
    });
});

test('the add-on calls need a session; getAddons replaces the list; signing out forgets it', async () => {
    await server({
        '/api/auth/login.php': login({ addons: [NIGHT] }),
        '/api/auth/addons.php': { json: { success: true, addons: [PRO] } },
    }, async ({ baseUrl, seen }) => {
        const out = new PwfClient({ appSecret: SECRET, baseUrl, hardwareId: 'H1' });
        await assert.rejects(out.redeemAddon('ANY'), PwfError);
        await assert.rejects(out.getAddons(), PwfError);
        const c = await signedIn(baseUrl);
        assert.deepEqual((await c.getAddons()).map((a) => a.code), ['pro_mode']);
        assert.deepEqual(seen.at(-1).body, { session_id: 's' });
        assert.equal(c.hasAddon('night_city'), false);
        await c.logout();
        assert.deepEqual(c.addons, []);
    });
});

test('heartbeats update the add-ons and emit addonsChanged only on a change', async () => {
    const lists = [[], [NIGHT], [NIGHT], []];
    await server({
        '/api/auth/login.php': login({ addons: [] }),
        '/api/auth/heartbeat.php': ({ count }) => ({ json: { success: true, message: 'Heartbeat received', addons: lists[Math.min(count - 2, lists.length - 1)] } }),
    }, async ({ baseUrl, seen }) => {
        const c = await signedIn(baseUrl);
        const changes = [];
        c.on('addonsChanged', (addons) => changes.push(addons.map((a) => a.code).join(',')));
        c.heartbeatIntervalSeconds = 0.02;
        c.startHeartbeat();
        for (let i = 0; i < 100 && seen.filter((s) => s.path === '/api/auth/heartbeat.php').length < 5; i++) await sleep(20);
        c.stopHeartbeat();
        assert.deepEqual(changes, ['night_city', '']);
        assert.equal(c.isSignedIn, true);
    });
});

test('getResource checks the SHA-256; a changed file is refused; a locked one is NOT_FOUND', async () => {
    const data = Buffer.from('NIGHT-CITY-DATA');
    let mode = 'ok';
    await server({
        '/api/auth/resource.php': () => (mode === 'ok'
            ? { json: { success: true, name: 'maps.pak', size: data.length, sha256: createHash('sha256').update(data).digest('hex'), data: data.toString('base64') } }
            : mode === 'changed'
                ? { json: { success: true, name: 'maps.pak', sha256: '0'.repeat(64), data: Buffer.from('changed').toString('base64') } }
                : { json: { success: false, error_code: 'NOT_FOUND', message: 'No such file' } }),
    }, async ({ baseUrl, seen }) => {
        const c = await signedIn(baseUrl);
        assert.deepEqual(await c.getResource('maps.pak'), data);
        assert.deepEqual(seen.at(-1).body, { session_id: 's', name: 'maps.pak' });
        mode = 'changed';
        await assert.rejects(c.getResource('maps.pak'), PwfSecurityError);
        mode = 'locked';
        await assert.rejects(c.getResource('maps.pak'), (e) => e instanceof PwfRefusedError && e.errorCode === 'NOT_FOUND');
        await assert.rejects(c.getResource(''), TypeError);
    });
});

test('the Support ID comes with a key sign-in and an account sign-in, and goes with the session', async () => {
    await server({
        '/api/auth/login.php': login({ user: { license_key: 'K', support_id: '48271935' } }),
        '/api/auth/account-login.php': { plain: true, json: { success: true, session_id: 'a', heartbeat_interval: 30, user: { username: 'alice', support_id: '61837204' } } },
    }, async ({ baseUrl }) => {
        const c = await signedIn(baseUrl);
        assert.equal(c.supportId, '48271935');
        await c.logout();
        assert.equal(c.supportId, null);
        assert.equal((await c.accountLogin('alice', 's3cret-pass')).success, true);
        assert.equal(c.supportId, '61837204');
    });
});

test('no Support ID from an older server, and none after a refused sign-in', async () => {
    let refuse = false;
    await server({
        '/api/auth/login.php': () => (refuse ? { json: { success: false, error_code: 'INVALID_KEY' } } : login({ user: { license_key: 'K' } })),
    }, async ({ baseUrl }) => {
        const c = await signedIn(baseUrl);
        assert.equal(c.supportId, null);
        refuse = true;
        const d = new PwfClient({ appSecret: SECRET, baseUrl, hardwareId: 'H1' });
        assert.equal((await d.login('K')).success, false);
        assert.equal(d.supportId, null);
    });
});

// 1.5.0: PWF-REPLY-V2. Every request asks for it, and a reply counts only when its signature also covers the query
// string, the Authorization header and the app secret that request carried
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CryptoEnvelope, PwfClient, PwfSecurityError, signReply } from './clientUnderTest.js';

const SECRET = 'd'.repeat(64);

/** A reply signed as the server would sign it for the request fetch was given, or with one of the lies a proxy could try */
function signed(url, init, json, { lie = '', envelope = true } = {}) {
    const u = new URL(url);
    const headers = Object.fromEntries(Object.entries(init.headers).map(([k, v]) => [k.toLowerCase(), v]));
    const body = envelope ? new CryptoEnvelope(SECRET).encrypt(JSON.stringify(json)) : JSON.stringify(json);
    const req = { headers, method: init.method ?? 'GET', url: u.pathname + u.search };
    return new Response(body, { status: 200, headers: { 'Content-Type': 'application/json', 'X-PWF-Signature': signReply(req, init.body ?? '', 200, body, lie) } });
}

function client(answer) {
    const seen = [];
    const fetch = async (url, init) => { seen.push({ url, headers: init.headers }); return answer(url, init); };
    return { seen, c: new PwfClient({ appSecret: SECRET, hardwareId: 'H1', fetch }) };
}

const OK = { success: true, session_id: 'S1', user: { license_key: 'K1' } };

test('every request asks for PWF-REPLY-V2 and an honest V2 signature counts', async () => {
    const { seen, c } = client((url, init) => signed(url, init, OK));
    const res = await c.login('K1');
    assert.equal(res.success, true);
    assert.equal(seen[0].headers['X-PWF-Reply-Version'], '2');
});

test('a Bearer call with an honest signature works', async () => {
    const { seen, c } = client((url, init) => signed(url, init, { success: true, texts: { hello: 'Hi' } }));
    const res = await c.getEnvelope('/api/app/text.php', 'K1');   // what getTexts() sends for the signed-in key
    assert.equal(res.success, true);
    assert.equal(seen[0].headers.Authorization, 'Bearer K1');
});

test('a V1 signature for a V2 request is refused', async () => {
    const { c } = client((url, init) => signed(url, init, OK, { lie: 'v1' }));
    await assert.rejects(c.login('K1'), PwfSecurityError);
    assert.equal(c.isSignedIn, false);
});

test('a plain reply signed for another app is refused', async () => {
    // a proxy that points account sign-in at its own app gets a reply signed for that app's secret
    const { c } = client((url, init) => signed(url, init, OK, { lie: 'other_app', envelope: false }));
    await assert.rejects(c.accountLogin('user', 'pass'), PwfSecurityError);
    assert.equal(c.isSignedIn, false);
});

test('a reply signed for another Bearer key is refused', async () => {
    const { c } = client((url, init) => signed(url, init, { success: true, texts: {} }, { lie: 'other_key' }));
    await assert.rejects(c.getEnvelope('/api/app/text.php', 'K1'), PwfSecurityError);
});

test('a reply signed over a query string the request did not carry is refused', async () => {
    const { c } = client((url, init) => signed(url, init, { success: true }, { lie: 'added_query' }));
    await assert.rejects(c.getAppInfo(), PwfSecurityError);
});

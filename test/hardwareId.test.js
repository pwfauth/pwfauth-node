// 1.3.0: the hardware id has no stand-in any more, reg.exe runs from the system folder with /reg:64,
// and the id 1.2.0 and older sent from this PC goes along as hwid_prev at sign-in
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { hostname } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { getHardwareId, getPreviousHardwareId, _setProbesForTests } from '../src/hardwareId.js';
import { PwfError, PwfHardwareIdError } from '../src/errors.js';
import { CryptoEnvelope, PwfClient, setProbes, signReply } from './clientUnderTest.js';

const WINDOWS = process.platform === 'win32';
const KEY = 'HKLM\\SOFTWARE\\Microsoft\\Cryptography';
const SYSTEM = join(process.env.SystemRoot || 'C:\\Windows', 'System32');
const WOW = join(process.env.SystemRoot || 'C:\\Windows', 'SysWOW64', 'reg.exe');
const PLATFORM = Object.getOwnPropertyDescriptor(process, 'platform');
const GUID = '6f1c2b3a-0d4e-4f5a-8b6c-7d8e9f0a1b2c';
const regOut = (v) => `\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography\r\n    MachineGuid    REG_SZ    ${v}\r\n\r\n`;

function reg(exe, ...extra) {
    try {
        const out = execFileSync(exe, ['query', KEY, '/v', 'MachineGuid', ...extra], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
        const i = out.toUpperCase().indexOf('REG_SZ');
        return i < 0 ? '' : out.slice(i + 6).trim();
    } catch {
        return '';
    }
}

function asPlatform(name) {
    Object.defineProperty(process, 'platform', { ...PLATFORM, value: name });
}

afterEach(() => {
    Object.defineProperty(process, 'platform', PLATFORM);
    _setProbesForTests(null);
    setProbes(null);
});

test('Windows sends the MachineGuid of the 64-bit view', { skip: !WINDOWS }, () => {
    _setProbesForTests(null);
    assert.equal(getHardwareId(), reg(join(SYSTEM, 'reg.exe'), '/reg:64'));
});

test('Windows runs reg.exe from the system folder by its full path, with /reg:64', { skip: !WINDOWS }, () => {
    const seen = [];
    _setProbesForTests({ run: (file, args) => (seen.push([file, args]), regOut(GUID)) });
    assert.equal(getHardwareId(), GUID);
    assert.ok(isAbsolute(seen[0][0]), seen[0][0]);
    assert.equal(seen[0][0].toLowerCase(), join(SYSTEM, 'reg.exe').toLowerCase());
    assert.ok(seen[0][1].includes('/reg:64'));
});

test('a policy that blocks reg.exe: the id comes from the registry API through PowerShell', { skip: !WINDOWS }, () => {
    const seen = [];
    _setProbesForTests({ run: (file) => (seen.push(file), file.toLowerCase().endsWith('powershell.exe') ? `${GUID}\r\n` : '') });
    assert.equal(getHardwareId(), GUID);
    assert.equal(seen[1].toLowerCase(), join(SYSTEM, 'WindowsPowerShell', 'v1.0', 'powershell.exe').toLowerCase());
});

test('the PowerShell read gives the same MachineGuid as reg.exe', { skip: !WINDOWS }, () => {
    _setProbesForTests({ run: (file, args, timeout) => (file.toLowerCase().endsWith('reg.exe') ? '' : execFileSync(file, args, { encoding: 'utf8', timeout, stdio: ['ignore', 'pipe', 'ignore'] })) });
    assert.equal(getHardwareId(), reg(join(SYSTEM, 'reg.exe'), '/reg:64'));
});

test('Windows without a MachineGuid throws instead of sending a stand-in', { skip: !WINDOWS }, () => {
    _setProbesForTests({ run: () => '', hostname: () => 'DESKTOP-OLD' });
    assert.throws(() => getHardwareId(), (e) => e instanceof PwfHardwareIdError && e instanceof PwfError
        && e.message.includes('MachineGuid') && !e.message.endsWith('.'));
});

test('Linux reads /etc/machine-id', () => {
    asPlatform('linux');
    _setProbesForTests({ exists: (p) => p === '/etc/machine-id', read: () => '0f3c9a1b2d4e\n' });
    assert.equal(getHardwareId(), '0f3c9a1b2d4e');
});

test('Linux without a machine id sends the host name', () => {
    asPlatform('linux');
    _setProbesForTests({ exists: () => false, hostname: () => ' build-runner-7 ' });
    assert.equal(getHardwareId(), 'build-runner-7');
});

test('Linux without a machine id or a host name throws', () => {
    asPlatform('linux');
    _setProbesForTests({ exists: () => false, hostname: () => { throw new Error('no name'); } });
    assert.throws(() => getHardwareId(), (e) => e instanceof PwfHardwareIdError && e.message.includes('/etc/machine-id'));
});

test('macOS runs ioreg by its full path', () => {
    asPlatform('darwin');
    const seen = [];
    _setProbesForTests({ run: (file) => (seen.push(file), '  "IOPlatformUUID" = "5C1A7E2B-0000-4F00-9D3C-2E5B6A7C8D9E"\n') });
    assert.equal(getHardwareId(), '5C1A7E2B-0000-4F00-9D3C-2E5B6A7C8D9E');
    assert.equal(seen[0], '/usr/sbin/ioreg');
});

test('previous id: the old read without /reg:64 found nothing, so it was the host name', { skip: !WINDOWS }, () => {
    _setProbesForTests({ run: (file, args) => (args.includes('/reg:64') ? regOut(GUID) : ''), hostname: () => 'DESKTOP-OLD' });
    assert.equal(getPreviousHardwareId(), 'DESKTOP-OLD');
});

test('previous id: nothing to move when the old read found the same MachineGuid', { skip: !WINDOWS }, () => {
    _setProbesForTests({ run: () => regOut(GUID), hostname: () => 'DESKTOP-OLD' });
    assert.equal(getPreviousHardwareId(), null);
});

test('previous id: "unknown-host" is never sent', { skip: !WINDOWS }, () => {
    _setProbesForTests({ run: (file, args) => (args.includes('/reg:64') ? regOut(GUID) : ''), hostname: () => { throw new Error('no name'); } });
    assert.equal(getPreviousHardwareId(), null);
});

test('previous id: none when this PC has no id now', { skip: !WINDOWS }, () => {
    _setProbesForTests({ run: () => '', hostname: () => 'DESKTOP-OLD' });
    assert.equal(getPreviousHardwareId(), null);
});

test('previous id: none off Windows', () => {
    asPlatform('linux');
    _setProbesForTests({ exists: () => false, hostname: () => 'runner' });
    assert.equal(getPreviousHardwareId(), null);
});

test('a 32-bit Node on 64-bit Windows: 1.2.0 sent the host name, 1.3.0 the MachineGuid', { skip: !WINDOWS || !existsSync(WOW) || reg(WOW) !== '' }, () => {
    // A 32-bit process that runs System32\reg.exe gets the SysWOW64 one
    _setProbesForTests({
        run: (file, args, timeout) => {
            try {
                return execFileSync(file.toLowerCase() === join(SYSTEM, 'reg.exe').toLowerCase() ? WOW : file, args,
                    { encoding: 'utf8', timeout, stdio: ['ignore', 'pipe', 'ignore'] });
            } catch {
                return '';
            }
        },
    });
    assert.equal(getHardwareId(), reg(join(SYSTEM, 'reg.exe'), '/reg:64'));
    assert.equal(getPreviousHardwareId(), hostname().trim());
});

// ── what the client sends ──

const SECRET = 'c'.repeat(64);

async function withServer(fn) {
    const env = new CryptoEnvelope(SECRET);
    const seen = {};
    const server = createServer((req, res) => {
        let raw = '';
        req.on('data', (c) => { raw += c; });
        req.on('end', () => {
            const sealed = CryptoEnvelope.looksLikeEnvelope(raw);
            seen[req.url] = raw ? JSON.parse(sealed ? env.decrypt(raw) : raw) : {};
            const json = JSON.stringify(req.url === '/api/auth/trial.php' ? { success: true, license_key: 'T' }
                : { success: true, session_id: 's', heartbeat_interval: 30 });
            const reply = sealed || req.url === '/api/auth/heartbeat.php' || req.url === '/api/auth/check-key.php' ? env.encrypt(json) : json;
            res.writeHead(200, { 'Content-Type': 'application/json', 'X-PWF-Signature': signReply(req, raw, 200, reply) });
            res.end(reply);
        });
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    try {
        return await fn(`http://127.0.0.1:${server.address().port}`, seen);
    } finally {
        server.closeAllConnections?.();
        await new Promise((r) => server.close(r));
    }
}

const machine = (prev) => ({ run: (file, args) => (args.includes('/reg:64') ? regOut(GUID) : prev ? '' : regOut(GUID)), hostname: () => 'DESKTOP-OLD' });

test('login, accountLogin and createTrial send the previous id', { skip: !WINDOWS }, async () => {
    setProbes(machine(true));
    await withServer(async (baseUrl, seen) => {
        const c = new PwfClient({ appSecret: SECRET, baseUrl });
        assert.equal((await c.login('K')).success, true);
        assert.equal((await c.accountLogin('u', 'p')).success, true);
        assert.equal((await c.createTrial()).success, true);
        for (const path of ['/api/auth/login.php', '/api/auth/account-login.php', '/api/auth/trial.php']) {
            assert.equal(seen[path].hwid, GUID, path);
            assert.equal(seen[path].hwid_prev, 'DESKTOP-OLD', path);
        }
    });
});

test('heartbeat and checkKey send no previous id', { skip: !WINDOWS }, async () => {
    setProbes(machine(true));
    await withServer(async (baseUrl, seen) => {
        const c = new PwfClient({ appSecret: SECRET, baseUrl });
        await c.login('K');
        await c.checkKey('K');
        await c.heartbeat();
        for (const path of ['/api/auth/check-key.php', '/api/auth/heartbeat.php']) {
            assert.equal(seen[path].license_key, 'K', path);
            assert.equal('hwid_prev' in seen[path], false, path);
        }
    });
});

test('an id of your own sends no previous id and reads nothing from the PC', async () => {
    let reads = 0;
    setProbes({ run: () => (reads++, ''), hostname: () => (reads++, 'DESKTOP-OLD') });
    await withServer(async (baseUrl, seen) => {
        const c = new PwfClient({ appSecret: SECRET, baseUrl, hardwareId: 'my-own-id' });
        await c.login('K');
        assert.deepEqual(seen['/api/auth/login.php'], { license_key: 'K', hwid: 'my-own-id' });
        assert.equal(reads, 0);
    });
});

test('the same id as before sends no previous id', { skip: !WINDOWS }, async () => {
    setProbes(machine(false));
    await withServer(async (baseUrl, seen) => {
        await new PwfClient({ appSecret: SECRET, baseUrl }).login('K');
        assert.equal('hwid_prev' in seen['/api/auth/login.php'], false);
    });
});

test('a PC without an id fails at sign-in, not in the constructor', { skip: !WINDOWS }, async () => {
    setProbes({ run: () => '', hostname: () => 'DESKTOP-OLD' });
    await withServer(async (baseUrl, seen) => {
        const c = new PwfClient({ appSecret: SECRET, baseUrl });
        await assert.rejects(c.login('K'), (e) => e.name === 'PwfHardwareIdError');
        await assert.rejects(c.createTrial(), (e) => e.name === 'PwfHardwareIdError');
        await assert.rejects(c.accountLogin('u', 'p'), (e) => e.name === 'PwfHardwareIdError');
        assert.deepEqual(seen, {});
        assert.equal(c.isSignedIn, false);
    });
});

test('hardwareId can still be set', async () => {
    setProbes({ run: () => regOut(GUID), hostname: () => 'DESKTOP-OLD' });
    await withServer(async (baseUrl, seen) => {
        const c = new PwfClient({ appSecret: SECRET, baseUrl });
        c.hardwareId = 'set-later';
        assert.equal(c.hardwareId, 'set-later');
        await c.login('K');
        assert.deepEqual(seen['/api/auth/login.php'], { license_key: 'K', hwid: 'set-later' });
    });
});

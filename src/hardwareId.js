import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { hostname } from 'node:os';
import { join } from 'node:path';
import { PwfHardwareIdError } from './errors.js';

const CRYPTOGRAPHY_KEY = 'HKLM\\SOFTWARE\\Microsoft\\Cryptography';
const NO_WINDOWS_ID = `This PC has no Windows machine id (MachineGuid in ${CRYPTOGRAPHY_KEY}), so a license cannot be bound to it`;
const NO_OTHER_ID = 'This system has no machine id (/etc/machine-id) and no host name, so a license cannot be bound to it';

let cached = null;
let previous = null;
let previousKnown = false;

/**
 * A stable per-machine identifier, mirroring the .NET and Python clients so the same
 * machine produces the same HWID under any SDK
 *
 * Windows reads the cryptography MachineGuid from the 64-bit view of the registry, so a
 * 32-bit Node on 64-bit Windows reads the same value as a 64-bit one: reg.exe from the
 * system folder by its full path with /reg:64, never one found on the PATH or in the
 * working folder, and PowerShell's registry API when a policy blocks reg.exe. Linux reads
 * `/etc/machine-id`, macOS the IOPlatformUUID
 *
 * 1.3.0: no stand-in. When Windows gives no MachineGuid it throws PwfHardwareIdError
 * instead of sending the host name, or "unknown-host" when even that failed: other PCs can
 * share those. A Linux or macOS system without a machine id (some containers) sends its
 * host name, and throws when it has none either
 *
 * @returns {string}
 * @throws {PwfHardwareIdError}
 */
export function getHardwareId() {
    if (cached !== null) return cached;
    const windows = process.platform === 'win32';
    let value = '';
    try {
        value = String(resolve() || '').trim();
    } catch {
        value = '';
    }
    if (!value && !windows) value = safeHostname();
    if (!value) throw new PwfHardwareIdError(windows ? NO_WINDOWS_ID : NO_OTHER_ID);
    cached = value;
    return cached;
}

/**
 * The id pwfauth 1.2.0 and older sent from this machine, when it is not the one
 * {@link getHardwareId} gives; otherwise null
 *
 * Only Windows can differ. Those versions ran `reg` found on the PATH without /reg:64: in a
 * 32-bit Node on 64-bit Windows that reads the 32-bit view, where MachineGuid is missing, so
 * they sent the host name, as they did where a policy blocks reg.exe. The client sends this
 * id as `hwid_prev` when it signs in, and the server moves a key, an account or a trial still
 * bound to it to the new id once, so the customer keeps the same device seat
 *
 * @returns {string|null}
 */
export function getPreviousHardwareId() {
    if (previousKnown) return previous;
    let found = null;
    if (process.platform === 'win32') {
        let current = '';
        try {
            current = getHardwareId();
        } catch {
            current = '';
        }
        const old = current ? legacyWindowsId() : '';
        if (old && old !== current) found = old;
    }
    previous = found;
    previousKnown = true;
    return previous;
}

/** Clears the cache. Only useful in tests */
export function resetHardwareIdCache() {
    cached = null;
    previous = null;
    previousKnown = false;
}

function resolve() {
    if (process.platform === 'win32') return windowsMachineGuid();
    if (process.platform === 'darwin') return macPlatformUuid();
    for (const path of ['/etc/machine-id', '/var/lib/dbus/machine-id']) {
        if (probes.exists(path)) return probes.read(path).trim();
    }
    return '';
}

function systemDir() {
    // A 32-bit Node is given SysWOW64 for this folder, which is why reg.exe is told /reg:64
    return join(process.env.SystemRoot || process.env.windir || 'C:\\Windows', 'System32');
}

function regValue(out) {
    // "    MachineGuid    REG_SZ    2f5a1c8e-..."
    const marker = out.toUpperCase().indexOf('REG_SZ');
    return marker < 0 ? '' : out.slice(marker + 'REG_SZ'.length).trim();
}

function windowsMachineGuid() {
    const value = regValue(probes.run(join(systemDir(), 'reg.exe'), ['query', CRYPTOGRAPHY_KEY, '/v', 'MachineGuid', '/reg:64']));
    if (value) return value;
    // The "Prevent access to registry editing tools" policy stops reg.exe, not the registry API
    return probes.run(join(systemDir(), 'WindowsPowerShell', 'v1.0', 'powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command',
        "[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64').OpenSubKey('SOFTWARE\\Microsoft\\Cryptography').GetValue('MachineGuid')"],
    15000).trim();
}

function legacyWindowsId() {
    // What 1.2.0 and older computed: reg.exe in the process's own view, else the host name.
    // reg.exe now comes from the system folder by its full path, and their "unknown-host" is never sent
    return regValue(probes.run(join(systemDir(), 'reg.exe'), ['query', CRYPTOGRAPHY_KEY, '/v', 'MachineGuid'])) || safeHostname();
}

function macPlatformUuid() {
    const out = probes.run('/usr/sbin/ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice']);
    const m = /"IOPlatformUUID"\s*=\s*"([^"]+)"/.exec(out);
    return m ? m[1] : '';
}

function runProgram(file, args, timeout = 5000) {
    try {
        // windowsHide keeps a console window from flashing over a GUI app
        return execFileSync(file, args, {
            encoding: 'utf8',
            timeout,
            windowsHide: true,
            stdio: ['ignore', 'pipe', 'ignore'],
        });
    } catch {
        return '';
    }
}

function safeHostname() {
    try {
        return String(probes.hostname() || '').trim();
    } catch {
        return '';
    }
}

const realProbes = {
    run: runProgram,
    hostname: () => hostname(),
    exists: (path) => existsSync(path),
    read: (path) => readFileSync(path, 'utf8'),
};
let probes = realProbes;

/**
 * For this library's own tests: replaces how a program is run, the host name or the file
 * reads, and clears the cache. Not part of the API: the package exports only index.js
 */
export function _setProbesForTests(overrides) {
    probes = overrides ? { ...realProbes, ...overrides } : realProbes;
    resetHardwareIdCache();
}

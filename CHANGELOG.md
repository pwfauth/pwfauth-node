# Changelog

## 1.6.0

- Added customer password recovery by verified email, including a separate method for accounts with an authenticator.

## 1.5.2

- Updated the installation instructions in all four README languages to use `npm install pwfauth`. The SDK works the same as 1.5.1.

## 1.5.1

- A reply was read whole before its signature was checked, with no limit, so a reply forged on the way (it takes TLS
  interception) could fill the memory first. Now a reply over 4 MB is refused with `PwfSecurityError` (24 MB for
  `getResource()`, whose file travels inside the reply), from its Content-Length before a byte is read or as soon as
  it streams past the limit, and the connection is closed. The same limits as the C++ client
- Only a success keeps the heartbeat going. An encrypted failure with a code this client does not know (a code added
  later, a server error) started every count over, so a server that never confirmed the session again left the app
  running. It is now a beat without an answer: `maxHeartbeatFailures` in a row end the session with `NETWORK_LOST`,
  as in the clients the SDK generator makes. An encrypted `RATE_LIMITED` uses the `maxRateLimitedBeats` budget
- Same signing key and API as 1.5.0

## 1.5.0

- **Signed replies, version 2 (PWF-REPLY-V2).** Every request sends `X-PWF-Reply-Version: 2`, and a reply only counts
  when its signature also covers the query string, the `Authorization` header and the app secret that request carried.
  A proxy that put another license key in `Authorization`, sent a plain call such as `accountLogin()` to another app
  with that app's secret, or added a query string got a reply that 1.4.0 accepted: 1.5.0 rejects it with
  `PwfSecurityError`. A reply signed the old way (PWF-REPLY-V1) is rejected too, so taking the version header away on
  the way gets nothing past it
- Same signing key, same API otherwise. pwfauth.com signs both versions, so 1.4.0 and older keep working

## 1.4.0

Level with the Python (1.8.0) and .NET (1.10.0) clients

- When pwfauth.com gives no reply at all (some networks block the name: Etisalat in the UAE answers "no such
  domain"), the same request goes to the same server as `https://pwfauth.net`, and the client stays on it. Only a
  request that certainly never reached a server (the name does not resolve, no connection, a certificate that is not
  ours), or that timed out before this client ever got a reply, goes there; a reply, even an error reply, is never
  sent to the other name. Both names are fixed in the library and `baseUrl` still accepts only `https://pwfauth.com`
- A request that got no reply at all because its connection closed on the way (Windows error 10054) is sent once
  more on a new connection, 0.3 s later. A reply, a reply that drops while it is read, a timeout and a certificate
  that fails are never sent twice
- `supportId`: the 8-digit Support ID of the signed-in key or account (`user.support_id` in the sign-in reply), null
  after `logout()` or an ended session; `res.license.supportId` has it too. Docs:
  https://pwfauth.com/docs?p=licences#support-id
- User variables: `setVariable(name, value)`, `getVariable(name)` (null when never set), `getVariables()` and
  `deleteVariable(name)`. Docs: https://pwfauth.com/docs?p=variables
- Add-ons: `addons`, `hasAddon(code)`, `redeemAddon(key)`, `getAddons()` and the `addonsChanged` event from the
  heartbeat. Refusals: `PwfErrorCodes.ADDON_KEY_NOT_FOUND`, `ADDON_KEY_USED`, `ADDON_UNAVAILABLE`. Docs:
  https://pwfauth.com/docs?p=applications#addons
- Protected files: `getResource(name)` resolves to a Buffer whose SHA-256 is checked
- `PwfRefusedError` is what those calls reject with when the server refuses (`errorCode`, the message, `response`)
- Same signing key as 1.3.0, and the TypeScript definitions cover all of it

## 1.3.0

- **The current server signing key.** 1.2.0 pins the key the server signed with before and cannot talk to the
  current server: every call fails with `PwfSecurityError` "Missing or invalid server signature". 1.3.0 pins the
  current key, the one the .NET (1.5.0 and newer) and Python (1.3.0 and newer) clients pin. PWF-REPLY-V1 is unchanged
- **One machine id on every Windows PC.** The id is the MachineGuid of the 64-bit registry view: `reg.exe` from the
  system folder by its full path with `/reg:64`, and PowerShell's registry API when a policy blocks `reg.exe`. A
  32-bit Node on 64-bit Windows now sends the same id as a 64-bit one and as the .NET and Python clients. Before, the
  client ran `reg` found on the PATH or in the working folder: in a 32-bit process that reads the 32-bit view, where
  MachineGuid is missing, so it sent the host name
- **No stand-in.** When Windows gives no MachineGuid, `login()`, `accountLogin()` and `createTrial()` reject with
  `PwfHardwareIdError` (a `PwfError`) instead of sending the host name, or `"unknown-host"` when even that failed,
  which other PCs share. The constructor no longer reads the id: `hardwareId` is read on first use. Linux sends
  `/etc/machine-id`, macOS its platform UUID (`/usr/sbin/ioreg` by its full path), and a Linux system without a
  machine id (some containers) its host name
- **Customers keep their seat.** When this PC sent another id under 1.2.0 or older, `login()`, `accountLogin()` and
  `createTrial()` send it along as `hwid_prev`, and the server moves a key, an account or a used trial still bound to
  it to the new id, once. `getPreviousHardwareId()` returns that old id (null when there is none). Nothing is sent
  when you pass `hardwareId` yourself
- `createTrial()` is now `async`, so a missing id rejects its promise like every other call

## 1.2.0

- Pin the production HTTPS origin and independently verify every server response.
- Reject missing, forged, tampered and replayed responses before parsing.
- Disable redirects in the default transport. Custom transports are trusted application code and must retain TLS validation and disable redirects.


All notable changes to the [`pwfauth`](https://www.npmjs.com/package/pwfauth) package.
Versions follow [semantic versioning](https://semver.org).

## 1.1.0 — 2026-10-05

Brings the Node client level with the .NET client (`PWFAuth` 1.3.0) and the Python
client (`pwfauth` 1.1.0).

### Security

- **The kill switch cannot be dodged by moving the clock.** The server refuses a request
  whose timestamp is more than five minutes off with a plain `CRYPTO_ERROR`. In 1.0.0 the
  heartbeat treated that as transient and kept the session alive forever, deaf to bans.
  - Only an encrypted reply now counts as an answer.
  - `maxHeartbeatFailures` beats in a row without one end the session. The causes can be
    no reply, a plain refusal, or a reply that fails verification.
  - The session ends with `CLOCK_SKEW` when every refusal blamed the clock, and with
    `NETWORK_LOST` otherwise.
  - HTTP 429 has its own budget, `maxRateLimitedBeats` (10).
- **A fake plain "success" is refused.** Login, check key, heartbeat, logout and the app
  content seal every reply once the server has accepted the app secret. A plain
  `{"success": true}` therefore came from a proxy, a hosts-file redirect or a fake server.
  - It now rejects with the new `PwfSecurityError`. In 1.0.0 it signed the user in.
  - In the heartbeat it counts as an unanswered beat.

### Added

- A wrong system clock repairs itself. The server's clock refusal carries
  `"reason": "CLOCK_SKEW"` and `server_time`. The client shifts its timestamps by the
  difference and sends the request once more.
  - Only one retry per call, and only for a plain reply.
  - Opt out with `autoCorrectClock: false`.
  - `client.clockOffsetSeconds` and `CryptoEnvelope.clockOffsetSeconds` show the shift.
- `resetHardwareId(licenseKey, reason)`: an instant self-service move to a new PC
  (`POST /api/customer/reset-hwid.php`).
  - It unbinds every device of the key and ends its sessions.
  - It is subject to the app's switch and cooldown (12 hours by default).
  - The reason defaults to "Reset from app", up to 255 characters, never split inside an
    emoji.
- `registerAccountWithKey(username, password, licenseKey, email)`: the account gets the
  key's time and device limit, and the key is used up.
- `redeemKey(licenseKey, username?, password?)` adds a key's time to an account
  (`POST /api/auth/account-redeem.php`). It works with the username and password, or
  through the session opened by `accountLogin()`.
- `PwfErrorCodes` gains:
  - `OPEN_ACCESS_LIMIT`;
  - moves: `KEY_NOT_ACTIVE`, `NO_HWID`, `RATE_LIMITED`, `SELF_RESET_DISABLED`;
  - accounts on keys: `KEY_REQUIRED`, `KEY_ALREADY_USED`, `KEY_IN_USE`, `KEY_REDEEMED`,
    `ALREADY_LIFETIME`, `USERNAME_EXISTS`;
  - others: `CRYPTO_ERROR`, `CLOCK_SKEW`. `endsSession('CLOCK_SKEW')` is true.
- `PwfResponse.isEnveloped` and `PwfResponse.statusCode`.
- `VERSION` export.
- New options: `maxRateLimitedBeats`, `autoCorrectClock` and `userAgent`.

### Changed

- Every request sends `User-Agent: pwfauth-node/1.1.0 (+https://pwfauth.com)`.
  Override it with the `userAgent` option.
- A request that never reached the server now says "Cannot reach the license server: …".
  Before, every network failure was reported as a timeout.
- `trackSocialClick(linkId)` validates the id (a number, or a numeric string).
- `changeAccountPassword()` validates its arguments and returns a promise.
- `stopHeartbeat()` and `logout()` silence a beat already in flight, so `sessionEnded`
  never fires after a logout.
- `logout()` documentation: it ends the session; the key stays bound to this machine.
- `requestHardwareReset()` is deprecated, with a one-time `DeprecationWarning`: the
  dashboard does not show those requests. Use `resetHardwareId()`.
- `baseUrl`, `maxHeartbeatFailures` and `maxRateLimitedBeats` are validated in the
  constructor.

## 1.0.0 — 2026-08-04

- First release.

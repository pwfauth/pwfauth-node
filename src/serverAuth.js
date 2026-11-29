import { createHash, createPublicKey, randomBytes, verify, constants } from 'node:crypto';
import { PwfSecurityError } from './errors.js';
const key = createPublicKey(`-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEArJgpZLCvg6z08gEFN4l/
x0FiSYQTsuff7bpb5BHFl7/263J0GOk4YCyt+kXftiURGN4J96KZ4ktAV2tgbu5p
D0LrUa97YLOOkDYIepzbYeSgL8CMQIiDkP86XEp/q2wC7y8weqyRV4fUV8SFNZ3M
gzwRI+aJxYyJGsPheK7Olq2HD5Dx+idjAz8PEbxLWqbNHnS2PdiZ34jC8darQqKI
EW65oBeE6ihulLLDqn1miV8tiEjorROyaCE3oScHzyHB7ZPH2YWcW7vYjgk9ED93
zy3/DrAwyfyWfK2jvb231OFI5+OWKR7XsErlOm3xgAwUkcN3kLxi5/tIbkq3bFOm
OJEr0hWO/nmUmlyCnBA400xjwEUajXmwILugv5QlLkhKtK31upMTTA9XEloerHyC
N4NUGx3+4NqNP07cFkTcH1PpinFRp/iVHLX6M2Zabd+V0rynn2X9STtWmRrKPMMB
AGV+hS8RMg4oliIqmf8FKooQ3HGaL7EoV4n0wgzXG4v9AgMBAAE=
-----END PUBLIC KEY-----`);
export const newNonce = () => randomBytes(32).toString('hex');
export function validateOrigin(url) {
    if (typeof url !== 'string' || url.replace(/\/+$/, '') !== 'https://pwfauth.com') throw new PwfSecurityError('Only https://pwfauth.com is supported.');
}
export function validatePath(path) {
    if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//') || /[\\#\r\n]/.test(path)) throw new PwfSecurityError('Invalid API path.');
}
// The text the server signs. PWF-REPLY-V2 (1.5.0) binds the query string of path, the Authorization header and the
// app secret the request carried, each '' when it has none; version 1 builds PWF-REPLY-V1, the format up to 1.4.0
export function replyMaterial(nonce, method, path, request, status, body, authorization = '', appSecret = '', version = 2) {
    const hash = value => createHash('sha256').update(value ?? '').digest('hex');
    const url = new URL(path, 'https://pwfauth.com');
    const head = version === 1 ? ['PWF-REPLY-V1', nonce, method, url.pathname]
        : ['PWF-REPLY-V2', nonce, method, url.pathname, hash(url.search.replace(/^\?/, '')), hash(authorization), hash(appSecret)];
    return [...head, hash(request ?? ''), String(status), hash(body)].join('\n');
}
export function verifyReply(nonce, method, path, request, status, body, signature, authorization = '', appSecret = '', version = 2) {
    const material = replyMaterial(nonce, method, path, request, status, body, authorization, appSecret, version);
    if (!signature || !/^[A-Za-z0-9+/]+={0,2}$/.test(signature) || !verify('sha256', Buffer.from(material), {key, padding: constants.RSA_PKCS1_PADDING}, Buffer.from(signature, 'base64'))) throw new PwfSecurityError('Missing or invalid server signature.');
}

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PwfClient } from '../src/client.js';

test('customer password recovery wire format', async () => {
    const client = Object.create(PwfClient.prototype);
    client.postPlain = (path, body) => [path, body];
    assert.deepEqual(await client.forgotPassword('alex', 'alex@example.org'),
        ['/api/auth/forgot-password.php', {username: 'alex', email: 'alex@example.org'}]);
    const reset = '/api/auth/reset-password.php';
    assert.deepEqual(await client.resetPassword('abc', 'new password'),
        [reset, {code: 'abc', new_password: 'new password'}]);
    assert.deepEqual(await client.resetPasswordWithOtp('abc', 'new password', '012345'),
        [reset, {code: 'abc', new_password: 'new password', otp: '012345'}]);
});

import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';
import mongoose from 'mongoose';
import request from 'supertest';

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/umbra_login_test';
process.env.CLIENT_ORIGIN = 'http://localhost:5173';
process.env.JWT_ACCESS_SECRET = 'login-test-access-secret-key-at-least-32-chars';
process.env.JWT_REFRESH_SECRET = 'login-test-refresh-secret-key-distinct-32-chars';
process.env.JWT_ACCESS_EXPIRES_IN = '15m';
process.env.JWT_REFRESH_EXPIRES_IN = '7d';
process.env.COOKIE_SECURE = 'false';
process.env.COOKIE_SAME_SITE = 'strict';
process.env.AUTH_LOGIN_RATE_LIMIT_MAX = '100';
process.env.AUTH_REGISTER_RATE_LIMIT_MAX = '100';

const { default: app } = await import('../src/app.js');
const { default: env } = await import('../src/config/env.js');
const { default: User } = await import('../src/models/user.model.js');
const { default: RefreshToken } = await import('../src/models/refreshToken.model.js');
const { hashToken } = await import('../src/utils/tokenHash.js');
const { createRateLimiter } = await import('../src/middlewares/rateLimit.js');

function extractRefreshCookie(res) {
  const cookies = res.headers['set-cookie'] || [];
  const raw = cookies.find((c) => c.startsWith(`${env.refreshCookieName}=`));
  if (!raw) return null;
  const value = raw.split(';')[0].slice(`${env.refreshCookieName}=`.length);
  return { raw, value };
}

describe('Milestone 2.2: Login API', () => {
  const baseUser = {
    email: 'alice@umbra.dev',
    displayName: 'Alice',
    password: 'StrongPassword123!',
  };

  before(async () => {
    await mongoose.connect(env.mongoUri, { autoIndex: true });
    await User.syncIndexes();
    await RefreshToken.syncIndexes();
  });

  beforeEach(async () => {
    await User.deleteMany({});
    await RefreshToken.deleteMany({});
  });

  after(async () => {
    await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
  });

  it('logs in successfully, normalizes email, omits passwordHash, and sets HttpOnly hashed refresh cookie', async () => {
    await request(app).post('/api/v1/auth/register').send(baseUser);

    const res = await request(app).post('/api/v1/auth/login').send({
      email: '  ALICE@UMBRA.DEV  ',
      password: baseUser.password,
    });

    assert.equal(res.status, 200);
    assert.equal(res.body.user.email, 'alice@umbra.dev');
    assert.equal(res.body.user.displayName, 'Alice');
    assert.equal(res.body.user.role, 'user');
    assert.equal(res.body.user.vaultInitialized, false);
    assert.equal(res.body.user.passwordHash, undefined);
    assert.equal(res.body.refreshToken, undefined);
    assert.equal(typeof res.body.accessToken, 'string');

    const cookie = extractRefreshCookie(res);
    assert.ok(cookie && cookie.value.length > 20);
    assert.match(cookie.raw, /HttpOnly/i);
    assert.match(cookie.raw, /SameSite=Strict/i);
    assert.match(cookie.raw, /Path=\/api\/v1\/auth/i);

    const stored = await RefreshToken.find({ user: res.body.user.id });
    assert.equal(stored.length, 1);
    assert.equal(stored[0].tokenHash, hashToken(cookie.value));
    assert.notEqual(stored[0].tokenHash, cookie.value);
  });

  it('returns identical generic 401 error for incorrect password and nonexistent email', async () => {
    await request(app).post('/api/v1/auth/register').send(baseUser);

    const wrongPass = await request(app).post('/api/v1/auth/login').send({
      email: baseUser.email,
      password: 'WrongPassword123!',
    });

    const missingEmail = await request(app).post('/api/v1/auth/login').send({
      email: 'nobody@umbra.dev',
      password: 'WrongPassword123!',
    });

    assert.equal(wrongPass.status, 401);
    assert.equal(missingEmail.status, 401);
    assert.deepEqual(wrongPass.body.error, missingEmail.body.error);
    assert.equal(wrongPass.body.error.code, 'INVALID_CREDENTIALS');
    assert.equal(extractRefreshCookie(wrongPass), null);
    assert.equal(extractRefreshCookie(missingEmail), null);
  });

  it('rejects missing fields and unknown fields with Zod without echoing password', async () => {
    const secret = 'NeverEchoThisPassword!9';

    const missing = await request(app).post('/api/v1/auth/login').send({ email: baseUser.email });
    assert.equal(missing.status, 400);
    assert.equal(missing.body.error.code, 'VALIDATION_ERROR');

    const unknown = await request(app).post('/api/v1/auth/login').send({
      email: baseUser.email,
      password: secret,
      role: 'admin',
    });
    assert.equal(unknown.status, 400);
    assert.equal(unknown.body.error.code, 'VALIDATION_ERROR');
    assert.equal(JSON.stringify(unknown.body).includes(secret), false);
  });

  it('enforces consistent 429 JSON response when rate limit is exceeded', async () => {
    const express = (await import('express')).default;
    const limitedApp = express();
    limitedApp.post(
      '/login-test',
      createRateLimiter({
        windowMs: 60000,
        max: 2,
        code: 'LOGIN_RATE_LIMITED',
        message: 'Too many login attempts.',
      }),
      (_req, res) => res.status(200).json({ ok: true }),
    );

    assert.equal((await request(limitedApp).post('/login-test')).status, 200);
    assert.equal((await request(limitedApp).post('/login-test')).status, 200);
    const blocked = await request(limitedApp).post('/login-test');
    assert.equal(blocked.status, 429);
    assert.equal(blocked.body.error.code, 'LOGIN_RATE_LIMITED');
  });
});

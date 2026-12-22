import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';
import mongoose from 'mongoose';
import request from 'supertest';

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/umbra_logout_test';
process.env.CLIENT_ORIGIN = 'http://localhost:5173';
process.env.JWT_ACCESS_SECRET = 'logout-test-access-secret-key-at-least-32-chars';
process.env.JWT_REFRESH_SECRET = 'logout-test-refresh-secret-key-distinct-32-chars';
process.env.COOKIE_SECURE = 'false';
process.env.AUTH_LOGIN_RATE_LIMIT_MAX = '100';
process.env.AUTH_REGISTER_RATE_LIMIT_MAX = '100';
process.env.AUTH_REFRESH_RATE_LIMIT_MAX = '100';

const { default: app } = await import('../src/app.js');
const { default: env } = await import('../src/config/env.js');
const { default: User } = await import('../src/models/user.model.js');
const { default: RefreshToken } = await import('../src/models/refreshToken.model.js');
const { hashToken } = await import('../src/utils/tokenHash.js');

const CSRF_HEADER = { 'X-Requested-With': 'umbra' };

function extractRefreshCookie(res) {
  const cookies = res.headers['set-cookie'] || [];
  const raw = cookies.find((c) => c.startsWith(`${env.refreshCookieName}=`));
  if (!raw) return null;
  const value = raw.split(';')[0].slice(`${env.refreshCookieName}=`.length);
  return { raw, value };
}

describe('Milestone 2.2: Logout & Logout-All API', () => {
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

  it('revokes refresh session, clears cookie, and prevents subsequent refresh on logout', async () => {
    await request(app).post('/api/v1/auth/register').send({
      email: 'heidi@umbra.dev',
      displayName: 'Heidi',
      password: 'HeidiStrongPassword!1',
    });

    const loginRes = await request(app).post('/api/v1/auth/login').send({
      email: 'heidi@umbra.dev',
      password: 'HeidiStrongPassword!1',
    });
    const cookie = extractRefreshCookie(loginRes);

    const logoutRes = await request(app)
      .post('/api/v1/auth/logout')
      .set('Cookie', `${env.refreshCookieName}=${cookie.value}`)
      .set(CSRF_HEADER);

    assert.equal(logoutRes.status, 200);
    assert.match((logoutRes.headers['set-cookie'] || []).join(';'), new RegExp(`${env.refreshCookieName}=;`));

    const stored = await RefreshToken.findOne({ tokenHash: hashToken(cookie.value) });
    assert.ok(stored.revokedAt);
    assert.equal(stored.revokedReason, 'logout');

    const refreshAfterLogout = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${env.refreshCookieName}=${cookie.value}`)
      .set(CSRF_HEADER);
    assert.equal(refreshAfterLogout.status, 401);
  });

  it('handles repeated logout and missing/invalid cookie safely', async () => {
    const noCookie = await request(app).post('/api/v1/auth/logout').set(CSRF_HEADER);
    assert.equal(noCookie.status, 200);

    const junkCookie = await request(app)
      .post('/api/v1/auth/logout')
      .set('Cookie', `${env.refreshCookieName}=not-a-real-token`)
      .set(CSRF_HEADER);
    assert.equal(junkCookie.status, 200);
  });

  it('revokes all active sessions across devices on POST /api/v1/auth/logout-all', async () => {
    await request(app).post('/api/v1/auth/register').send({
      email: 'ivan@umbra.dev',
      displayName: 'Ivan',
      password: 'IvanStrongPassword!1',
    });

    const login1 = await request(app).post('/api/v1/auth/login').send({
      email: 'ivan@umbra.dev',
      password: 'IvanStrongPassword!1',
    });
    const login2 = await request(app).post('/api/v1/auth/login').send({
      email: 'ivan@umbra.dev',
      password: 'IvanStrongPassword!1',
    });

    const cookie1 = extractRefreshCookie(login1);
    const cookie2 = extractRefreshCookie(login2);

    // Unauthenticated logout-all must be rejected.
    const unauth = await request(app).post('/api/v1/auth/logout-all');
    assert.equal(unauth.status, 401);

    const logoutAllRes = await request(app)
      .post('/api/v1/auth/logout-all')
      .set('Authorization', `Bearer ${login1.body.accessToken}`);
    assert.equal(logoutAllRes.status, 200);

    const refresh1 = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${env.refreshCookieName}=${cookie1.value}`)
      .set(CSRF_HEADER);
    const refresh2 = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${env.refreshCookieName}=${cookie2.value}`)
      .set(CSRF_HEADER);

    assert.equal(refresh1.status, 401);
    assert.equal(refresh2.status, 401);
  });
});

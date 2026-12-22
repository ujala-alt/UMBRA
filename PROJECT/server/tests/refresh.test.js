import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, beforeEach, describe, it } from 'node:test';
import jwt from 'jsonwebtoken';
import mongoose from 'mongoose';
import request from 'supertest';

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/umbra_refresh_test';
process.env.CLIENT_ORIGIN = 'http://localhost:5173';
process.env.JWT_ACCESS_SECRET = 'refresh-test-access-secret-key-at-least-32-chars';
process.env.JWT_REFRESH_SECRET = 'refresh-test-refresh-secret-key-distinct-32-chars';
process.env.COOKIE_SECURE = 'false';
process.env.AUTH_LOGIN_RATE_LIMIT_MAX = '100';
process.env.AUTH_REGISTER_RATE_LIMIT_MAX = '100';
process.env.AUTH_REFRESH_RATE_LIMIT_MAX = '100';

const { default: app } = await import('../src/app.js');
const { default: env } = await import('../src/config/env.js');
const { default: User } = await import('../src/models/user.model.js');
const { default: RefreshToken } = await import('../src/models/refreshToken.model.js');
const { hashToken, generateFamilyId } = await import('../src/utils/tokenHash.js');

const CSRF_HEADER = { 'X-Requested-With': 'umbra' };

function extractRefreshCookie(res) {
  const cookies = res.headers['set-cookie'] || [];
  const raw = cookies.find((c) => c.startsWith(`${env.refreshCookieName}=`));
  if (!raw) return null;
  const value = raw.split(';')[0].slice(`${env.refreshCookieName}=`.length);
  return { raw, value };
}

async function registerAndLogin(email = 'frank@umbra.dev') {
  const password = 'FrankStrongPassword!22';
  await request(app).post('/api/v1/auth/register').send({
    email,
    displayName: 'Frank',
    password,
  });
  return request(app).post('/api/v1/auth/login').send({ email, password });
}

describe('Milestone 2.2: Refresh Token Rotation, Reuse Detection & CSRF', () => {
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

  it('rotates refresh token, links replacement ID, invalidates old token, and new token works', async () => {
    const loginRes = await registerAndLogin();
    const cookie1 = extractRefreshCookie(loginRes);

    const refresh1 = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${env.refreshCookieName}=${cookie1.value}`)
      .set('Origin', 'http://localhost:5173')
      .set(CSRF_HEADER);

    assert.equal(refresh1.status, 200);
    assert.equal(typeof refresh1.body.accessToken, 'string');
    const cookie2 = extractRefreshCookie(refresh1);
    assert.ok(cookie2 && cookie2.value !== cookie1.value);

    // Check DB linkage: old token revoked & points to new token ID.
    const oldDoc = await RefreshToken.findOne({ tokenHash: hashToken(cookie1.value) });
    const newDoc = await RefreshToken.findOne({ tokenHash: hashToken(cookie2.value) });
    assert.ok(oldDoc.revokedAt);
    assert.equal(oldDoc.revokedReason, 'rotated');
    assert.equal(oldDoc.replacedByTokenId.toString(), newDoc._id.toString());
    assert.equal(newDoc.familyId, oldDoc.familyId);
    assert.equal(newDoc.revokedAt, null);

    // New refresh token can rotate again cleanly.
    const refresh2 = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${env.refreshCookieName}=${cookie2.value}`)
      .set(CSRF_HEADER);
    assert.equal(refresh2.status, 200);

    // Returned access token grants access to /me.
    const meRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${refresh2.body.accessToken}`);
    assert.equal(meRes.status, 200);
  });

  it('detects reuse of an already-rotated token and revokes the entire session family', async () => {
    const loginRes = await registerAndLogin('reuse@umbra.dev');
    const cookie1 = extractRefreshCookie(loginRes);

    const refresh1 = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${env.refreshCookieName}=${cookie1.value}`)
      .set(CSRF_HEADER);
    const cookie2 = extractRefreshCookie(refresh1);

    // Replay old token 1 -> reuse detected!
    const replay = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${env.refreshCookieName}=${cookie1.value}`)
      .set(CSRF_HEADER);

    assert.equal(replay.status, 401);
    assert.equal(replay.body.error.code, 'REFRESH_TOKEN_REUSED');
    assert.match((replay.headers['set-cookie'] || []).join(';'), new RegExp(`${env.refreshCookieName}=;`));

    // Token 2 (active descendant in same family) must now also be rejected.
    const afterReuse = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${env.refreshCookieName}=${cookie2.value}`)
      .set(CSRF_HEADER);

    assert.equal(afterReuse.status, 401);
    assert.equal(afterReuse.body.error.code, 'REFRESH_TOKEN_REUSED');
  });

  it('handles concurrent refresh requests safely without issuing two active chains', async () => {
    const loginRes = await registerAndLogin('race@umbra.dev');
    const cookie = extractRefreshCookie(loginRes);

    const [resA, resB] = await Promise.all([
      request(app)
        .post('/api/v1/auth/refresh')
        .set('Cookie', `${env.refreshCookieName}=${cookie.value}`)
        .set(CSRF_HEADER),
      request(app)
        .post('/api/v1/auth/refresh')
        .set('Cookie', `${env.refreshCookieName}=${cookie.value}`)
        .set(CSRF_HEADER),
    ]);

    const statuses = [resA.status, resB.status].sort((a, b) => a - b);
    // Exactly one request may succeed; the concurrent duplicate is rejected with 401.
    assert.deepEqual(statuses, [200, 401]);
  });

  it('rejects expired, tampered, wrong-type, missing, and revoked refresh tokens', async () => {
    const loginRes = await registerAndLogin('invalid-rt@umbra.dev');
    const userId = loginRes.body.user.id;
    const validCookie = extractRefreshCookie(loginRes);

    // Missing cookie
    const missing = await request(app).post('/api/v1/auth/refresh').set(CSRF_HEADER);
    assert.equal(missing.status, 401);
    assert.equal(missing.body.error.code, 'REFRESH_TOKEN_MISSING');

    // Tampered token
    const tampered = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${env.refreshCookieName}=${validCookie.value}x`)
      .set(CSRF_HEADER);
    assert.equal(tampered.status, 401);
    assert.equal(tampered.body.error.code, 'INVALID_REFRESH_TOKEN');

    // Wrong token type (access token inside refresh cookie)
    const wrongType = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${env.refreshCookieName}=${loginRes.body.accessToken}`)
      .set(CSRF_HEADER);
    assert.equal(wrongType.status, 401);
    assert.equal(wrongType.body.error.code, 'INVALID_REFRESH_TOKEN');

    // Expired refresh JWT
    const expiredRefreshJwt = jwt.sign(
      { sub: userId, jti: crypto.randomUUID(), fid: generateFamilyId(), typ: 'refresh' },
      env.jwtRefreshSecret,
      {
        algorithm: 'HS256',
        issuer: env.jwtIssuer,
        audience: env.jwtAudience,
        expiresIn: '-10s',
      },
    );
    const expired = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${env.refreshCookieName}=${expiredRefreshJwt}`)
      .set(CSRF_HEADER);
    assert.equal(expired.status, 401);
    assert.equal(expired.body.error.code, 'REFRESH_TOKEN_EXPIRED');

    // Explicitly revoked session cannot refresh
    await RefreshToken.updateOne(
      { tokenHash: hashToken(validCookie.value) },
      { $set: { revokedAt: new Date(), revokedReason: 'logout' } },
    );
    const revoked = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${env.refreshCookieName}=${validCookie.value}`)
      .set(CSRF_HEADER);
    assert.equal(revoked.status, 401);
  });

  it('blocks refresh requests missing CSRF header or sent from a disallowed Origin', async () => {
    const loginRes = await registerAndLogin('csrf@umbra.dev');
    const cookie = extractRefreshCookie(loginRes);

    const noHeader = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${env.refreshCookieName}=${cookie.value}`);
    assert.equal(noHeader.status, 403);
    assert.equal(noHeader.body.error.code, 'CSRF_HEADER_REQUIRED');

    const badOrigin = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${env.refreshCookieName}=${cookie.value}`)
      .set('Origin', 'http://evil.example')
      .set(CSRF_HEADER);
    assert.equal(badOrigin.status, 403);
    assert.ok(['CORS_DENIED', 'CSRF_ORIGIN_DENIED'].includes(badOrigin.body.error.code));
  });

  it('confirms TTL index exists on refreshTokens.expiresAt', async () => {
    const indexes = await RefreshToken.collection.indexes();
    const ttlIndex = indexes.find((idx) => idx.key && idx.key.expiresAt === 1);
    assert.ok(ttlIndex, 'Expected TTL index on expiresAt');
    assert.equal(ttlIndex.expireAfterSeconds, 0);
  });
});

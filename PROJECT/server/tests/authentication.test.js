import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, beforeEach, describe, it } from 'node:test';
import jwt from 'jsonwebtoken';
import mongoose from 'mongoose';
import request from 'supertest';

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/umbra_auth_middleware_test';
process.env.CLIENT_ORIGIN = 'http://localhost:5173';
process.env.JWT_ACCESS_SECRET = 'auth-test-access-secret-key-at-least-32-chars';
process.env.JWT_REFRESH_SECRET = 'auth-test-refresh-secret-key-distinct-32-chars';
process.env.COOKIE_SECURE = 'false';
process.env.AUTH_LOGIN_RATE_LIMIT_MAX = '100';
process.env.AUTH_REGISTER_RATE_LIMIT_MAX = '100';

const { default: app } = await import('../src/app.js');
const { default: env } = await import('../src/config/env.js');
const { default: User } = await import('../src/models/user.model.js');
const { default: RefreshToken } = await import('../src/models/refreshToken.model.js');
const { generateRefreshToken } = await import('../src/utils/jwt.js');

describe('Milestone 2.2: JWT Verification & Authentication Middleware', () => {
  let userId;
  let validAccessToken;

  before(async () => {
    await mongoose.connect(env.mongoUri, { autoIndex: true });
    await User.syncIndexes();
    await RefreshToken.syncIndexes();
  });

  beforeEach(async () => {
    await User.deleteMany({});
    await RefreshToken.deleteMany({});

    const reg = await request(app).post('/api/v1/auth/register').send({
      email: 'dave@umbra.dev',
      displayName: 'Dave',
      password: 'DaveStrongPassword!1',
    });
    userId = reg.body.user.id;

    const loginRes = await request(app).post('/api/v1/auth/login').send({
      email: 'dave@umbra.dev',
      password: 'DaveStrongPassword!1',
    });
    validAccessToken = loginRes.body.accessToken;
  });

  after(async () => {
    await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
  });

  it('allows GET /api/v1/auth/me with valid access JWT and omits sensitive fields', async () => {
    const res = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${validAccessToken}`);

    assert.equal(res.status, 200);
    assert.equal(res.body.user.id, userId);
    assert.equal(res.body.user.email, 'dave@umbra.dev');
    assert.equal(res.body.user.passwordHash, undefined);
    assert.equal(res.body.user.refreshToken, undefined);

    // Ensure JWT payload itself contains no password, email, or vault keys.
    const decoded = jwt.decode(validAccessToken);
    assert.equal(decoded.typ, 'access');
    assert.equal(decoded.sub, userId);
    assert.equal(decoded.email, undefined);
    assert.equal(decoded.password, undefined);
    assert.equal(decoded.passwordHash, undefined);
    assert.equal(decoded.vaultKey, undefined);
  });

  it('rejects missing or malformed Bearer Authorization header', async () => {
    const missing = await request(app).get('/api/v1/auth/me');
    assert.equal(missing.status, 401);
    assert.equal(missing.body.error.code, 'AUTH_REQUIRED');

    const wrongScheme = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Token ${validAccessToken}`);
    assert.equal(wrongScheme.status, 401);
    assert.equal(wrongScheme.body.error.code, 'AUTH_REQUIRED');

    const emptyBearer = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', 'Bearer   ');
    assert.equal(emptyBearer.status, 401);
    assert.equal(emptyBearer.body.error.code, 'AUTH_REQUIRED');
  });

  it('rejects expired access token with TOKEN_EXPIRED', async () => {
    const expired = jwt.sign(
      { sub: userId, jti: crypto.randomUUID(), typ: 'access' },
      env.jwtAccessSecret,
      {
        algorithm: 'HS256',
        issuer: env.jwtIssuer,
        audience: env.jwtAudience,
        expiresIn: '-10s',
      },
    );

    const res = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${expired}`);

    assert.equal(res.status, 401);
    assert.equal(res.body.error.code, 'TOKEN_EXPIRED');
  });

  it('rejects invalid signature and unsigned alg:none JWTs', async () => {
    const badSignature = jwt.sign(
      { sub: userId, jti: crypto.randomUUID(), typ: 'access' },
      'completely-different-wrong-signing-secret-32-chars',
      {
        algorithm: 'HS256',
        issuer: env.jwtIssuer,
        audience: env.jwtAudience,
        expiresIn: '15m',
      },
    );

    const badSigRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${badSignature}`);
    assert.equal(badSigRes.status, 401);
    assert.equal(badSigRes.body.error.code, 'INVALID_TOKEN');

    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(
      JSON.stringify({ sub: userId, jti: crypto.randomUUID(), typ: 'access', iss: env.jwtIssuer, aud: env.jwtAudience }),
    ).toString('base64url');
    const algNoneRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${header}.${payload}.`);
    assert.equal(algNoneRes.status, 401);
    assert.equal(algNoneRes.body.error.code, 'INVALID_TOKEN');
  });

  it('rejects a refresh token presented as a Bearer access token (wrong token type)', async () => {
    const { token: refreshJwt } = generateRefreshToken({
      userId,
      familyId: crypto.randomUUID(),
    });

    const res = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${refreshJwt}`);
    assert.equal(res.status, 401);
    assert.equal(res.body.error.code, 'INVALID_TOKEN');

    // Even if signed with the access secret, typ !== 'access' must fail.
    const wrongTypSameSecret = jwt.sign(
      { sub: userId, jti: crypto.randomUUID(), typ: 'refresh' },
      env.jwtAccessSecret,
      {
        algorithm: 'HS256',
        issuer: env.jwtIssuer,
        audience: env.jwtAudience,
        expiresIn: '15m',
      },
    );
    const wrongTypRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${wrongTypSameSecret}`);
    assert.equal(wrongTypRes.status, 401);
    assert.equal(wrongTypRes.body.error.code, 'INVALID_TOKEN');
  });
});

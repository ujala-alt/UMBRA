import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';
import { verify } from '@node-rs/argon2';
import mongoose from 'mongoose';
import request from 'supertest';

// Configure isolated test environment BEFORE importing app/env modules.
process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/umbra_register_test';
process.env.CLIENT_ORIGIN = 'http://localhost:5173';
process.env.JWT_ACCESS_SECRET = 'register-test-access-secret-at-least-32-chars';
process.env.JWT_REFRESH_SECRET = 'register-test-refresh-secret-different-32-chars';
process.env.COOKIE_SECURE = 'false';

const { default: app } = await import('../src/app.js');
const { default: env } = await import('../src/config/env.js');
const { default: User } = await import('../src/models/user.model.js');

describe('Milestone 2.1: User Model and Registration API', () => {
  before(async () => {
    await mongoose.connect(env.mongoUri, { autoIndex: true });
    await User.syncIndexes();
  });

  beforeEach(async () => {
    await User.deleteMany({});
  });

  after(async () => {
    await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
  });

  it('preserves Milestone 1 GET /api/v1/health endpoint', async () => {
    const res = await request(app).get('/api/v1/health');
    assert.equal(res.status, 200);
    assert.equal(res.body.status, 'ok');
    assert.equal(res.body.database, 'connected');
  });

  it('registers a new user, normalizes email, hashes password with Argon2id, and omits passwordHash', async () => {
    const plainPassword = 'CorrectHorseBatteryStaple!2026';

    const res = await request(app)
      .post('/api/v1/auth/register')
      .send({
        email: '  Alice.Example@UMBRA.DEV  ',
        displayName: '  Alice  ',
        password: plainPassword,
      });

    assert.equal(res.status, 201);
    assert.equal(res.body.user.email, 'alice.example@umbra.dev');
    assert.equal(res.body.user.displayName, 'Alice');
    assert.equal(res.body.user.role, 'user');
    assert.equal(res.body.user.vaultInitialized, false);
    assert.equal(res.body.user.passwordHash, undefined);
    assert.equal(res.body.user.password, undefined);
    assert.equal(res.body.accessToken, undefined);
    assert.equal(res.headers['set-cookie'], undefined);

    // Default Mongoose query must exclude passwordHash.
    const defaultUser = await User.findById(res.body.user.id);
    assert.equal(defaultUser.passwordHash, undefined);

    // Explicitly selecting passwordHash confirms valid Argon2id hash (never plaintext).
    const dbUser = await User.findById(res.body.user.id).select('+passwordHash');
    assert.ok(dbUser.passwordHash.startsWith('$argon2id$'));
    assert.notEqual(dbUser.passwordHash, plainPassword);
    assert.equal(await verify(dbUser.passwordHash, plainPassword), true);
    assert.equal(await verify(dbUser.passwordHash, 'wrong-password'), false);
  });

  it('rejects duplicate email registration regardless of casing or whitespace', async () => {
    const first = await request(app)
      .post('/api/v1/auth/register')
      .send({
        email: 'alice@umbra.dev',
        displayName: 'Alice',
        password: 'StrongPassword123!',
      });
    assert.equal(first.status, 201);

    const second = await request(app)
      .post('/api/v1/auth/register')
      .send({
        email: '  ALICE@UMBRA.DEV  ',
        displayName: 'Alice Two',
        password: 'AnotherStrongPassword!456',
      });

    assert.equal(second.status, 409);
    assert.equal(second.body.error.code, 'REGISTRATION_CONFLICT');
    assert.equal(JSON.stringify(second.body).toLowerCase().includes('alice@umbra.dev'), false);

    const count = await User.countDocuments({ email: 'alice@umbra.dev' });
    assert.equal(count, 1);
  });

  it('handles concurrent duplicate registrations safely via the unique index', async () => {
    const payload = {
      email: 'race@umbra.dev',
      displayName: 'Race User',
      password: 'RaceSafePassword!2026',
    };

    const [resA, resB] = await Promise.all([
      request(app).post('/api/v1/auth/register').send(payload),
      request(app).post('/api/v1/auth/register').send(payload),
    ]);

    const statuses = [resA.status, resB.status].sort((a, b) => a - b);
    assert.deepEqual(statuses, [201, 409]);

    const count = await User.countDocuments({ email: 'race@umbra.dev' });
    assert.equal(count, 1);
  });

  it('rejects invalid payloads and unknown fields with Zod without echoing password', async () => {
    const weakPassword = 'short!';

    const res = await request(app)
      .post('/api/v1/auth/register')
      .send({
        email: 'not-an-email',
        displayName: 'A',
        password: weakPassword,
        role: 'admin',
      });

    assert.equal(res.status, 400);
    assert.equal(res.body.error.code, 'VALIDATION_ERROR');
    assert.ok(Array.isArray(res.body.error.details));
    assert.equal(JSON.stringify(res.body).includes(weakPassword), false);
    assert.equal(await User.countDocuments({}), 0);
  });

  it('verifies unique index exists on users.email', async () => {
    const indexes = await User.collection.indexes();
    const emailIndex = indexes.find((idx) => idx.key && idx.key.email === 1);
    assert.ok(emailIndex, 'Expected an index on email');
    assert.equal(emailIndex.unique, true);
  });
});

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, beforeEach, describe, it } from 'node:test';
import mongoose from 'mongoose';
import request from 'supertest';

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/umbra_vault_init_test';
process.env.CLIENT_ORIGIN = 'http://localhost:5173';
process.env.JWT_ACCESS_SECRET = 'vault-test-access-secret-key-at-least-32-chars';
process.env.JWT_REFRESH_SECRET = 'vault-test-refresh-secret-key-distinct-32-chars';
process.env.COOKIE_SECURE = 'false';
process.env.AUTH_LOGIN_RATE_LIMIT_MAX = '100';
process.env.AUTH_REGISTER_RATE_LIMIT_MAX = '100';
process.env.VAULT_INIT_RATE_LIMIT_MAX = '100';

const { default: app } = await import('../src/app.js');
const { default: env } = await import('../src/config/env.js');
const { default: User } = await import('../src/models/user.model.js');
const { default: RefreshToken } = await import('../src/models/refreshToken.model.js');
const { default: Vault } = await import('../src/models/vault.model.js');

function makeValidVaultPayload() {
  return {
    cryptoVersion: 1,
    kdfAlgorithm: 'Argon2id',
    kdfSalt: crypto.randomBytes(16).toString('base64'),
    kdfParameters: {
      memoryCost: 65536,
      timeCost: 3,
      parallelism: 1,
    },
    encryptionAlgorithm: 'AES-256-GCM',
    encryptedVaultKey: crypto.randomBytes(48).toString('base64'),
    wrappingNonce: crypto.randomBytes(12).toString('base64'),
  };
}

async function registerAndLogin(email, displayName, password) {
  const regRes = await request(app).post('/api/v1/auth/register').send({
    email,
    displayName,
    password,
  });
  const loginRes = await request(app).post('/api/v1/auth/login').send({
    email,
    password,
  });
  return {
    userId: regRes.body.user.id,
    accessToken: loginRes.body.accessToken,
  };
}

describe('Milestone 2.3: Secure Vault Initialization API', () => {
  let userA;
  let userB;

  before(async () => {
    await mongoose.connect(env.mongoUri, { autoIndex: true });
    await User.syncIndexes();
    await RefreshToken.syncIndexes();
    await Vault.syncIndexes();
  });

  beforeEach(async () => {
    await Vault.deleteMany({});
    await RefreshToken.deleteMany({});
    await User.deleteMany({});

    userA = await registerAndLogin('alice@umbra.dev', 'Alice', 'AliceStrongPass!123');
    userB = await registerAndLogin('bob@umbra.dev', 'Bob', 'BobStrongPass!456');
  });

  after(async () => {
    await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
  });

  it('rejects unauthenticated requests to vault endpoints', async () => {
    const statusRes = await request(app).get('/api/v1/vault/status');
    assert.equal(statusRes.status, 401);

    const initRes = await request(app)
      .post('/api/v1/vault/initialize')
      .send(makeValidVaultPayload());
    assert.equal(initRes.status, 401);
  });

  it('returns vaultInitialized: false before initialization', async () => {
    const res = await request(app)
      .get('/api/v1/vault/status')
      .set('Authorization', `Bearer ${userA.accessToken}`);

    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { vaultInitialized: false });
  });

  it('initializes vault with valid encrypted metadata and stores Buffers safely', async () => {
    const payload = makeValidVaultPayload();
    const res = await request(app)
      .post('/api/v1/vault/initialize')
      .set('Authorization', `Bearer ${userA.accessToken}`)
      .send(payload);

    assert.equal(res.status, 201);
    assert.equal(res.body.vaultInitialized, true);
    assert.equal(res.body.cryptoVersion, 1);
    assert.ok(res.body.initializedAt);
    assert.equal(res.body.encryptedVaultKey, undefined);
    assert.equal(res.body.kdfSalt, undefined);

    const vaultDoc = await Vault.findOne({ userId: userA.userId });
    assert.ok(vaultDoc);
    assert.equal(vaultDoc.cryptoVersion, 1);
    assert.equal(vaultDoc.kdfAlgorithm, 'Argon2id');
    assert.equal(vaultDoc.encryptionAlgorithm, 'AES-256-GCM');
    assert.equal(Buffer.isBuffer(vaultDoc.kdfSalt), true);
    assert.equal(vaultDoc.kdfSalt.length, 16);
    assert.equal(Buffer.isBuffer(vaultDoc.encryptedVaultKey), true);
    assert.equal(vaultDoc.encryptedVaultKey.length, 48);
    assert.equal(Buffer.isBuffer(vaultDoc.wrappingNonce), true);
    assert.equal(vaultDoc.wrappingNonce.length, 12);

    const userDoc = await User.findById(userA.userId);
    assert.equal(userDoc.vaultInitialized, true);

    const statusRes = await request(app)
      .get('/api/v1/vault/status')
      .set('Authorization', `Bearer ${userA.accessToken}`);
    assert.equal(statusRes.status, 200);
    assert.deepEqual(statusRes.body, { vaultInitialized: true });
  });

  it('isolates vault status between different authenticated users', async () => {
    await request(app)
      .post('/api/v1/vault/initialize')
      .set('Authorization', `Bearer ${userA.accessToken}`)
      .send(makeValidVaultPayload());

    const statusB = await request(app)
      .get('/api/v1/vault/status')
      .set('Authorization', `Bearer ${userB.accessToken}`);

    assert.equal(statusB.status, 200);
    assert.deepEqual(statusB.body, { vaultInitialized: false });
  });

  it('rejects payloads containing plaintext masterPassword, plaintextVaultKey, or userId', async () => {
    const withMasterPassword = {
      ...makeValidVaultPayload(),
      masterPassword: 'NeverSendThisPassword123!',
    };
    const res1 = await request(app)
      .post('/api/v1/vault/initialize')
      .set('Authorization', `Bearer ${userA.accessToken}`)
      .send(withMasterPassword);
    assert.equal(res1.status, 400);
    assert.equal(res1.body.error.code, 'VALIDATION_ERROR');

    const withPlaintextVek = {
      ...makeValidVaultPayload(),
      plaintextVaultKey: crypto.randomBytes(32).toString('base64'),
    };
    const res2 = await request(app)
      .post('/api/v1/vault/initialize')
      .set('Authorization', `Bearer ${userA.accessToken}`)
      .send(withPlaintextVek);
    assert.equal(res2.status, 400);
    assert.equal(res2.body.error.code, 'VALIDATION_ERROR');

    const withClientUserId = {
      ...makeValidVaultPayload(),
      userId: userB.userId,
    };
    const res3 = await request(app)
      .post('/api/v1/vault/initialize')
      .set('Authorization', `Bearer ${userA.accessToken}`)
      .send(withClientUserId);
    assert.equal(res3.status, 400);
    assert.equal(res3.body.error.code, 'VALIDATION_ERROR');
  });

  it('rejects invalid cryptoVersion, unsupported algorithms, weak KDF params, and bad lengths', async () => {
    const invalidPayloads = [
      { ...makeValidVaultPayload(), cryptoVersion: 99 },
      { ...makeValidVaultPayload(), kdfAlgorithm: 'SHA-256' },
      { ...makeValidVaultPayload(), encryptionAlgorithm: 'AES-128-ECB' },
      {
        ...makeValidVaultPayload(),
        kdfParameters: { memoryCost: 1024, timeCost: 1, parallelism: 1 },
      },
      {
        ...makeValidVaultPayload(),
        kdfSalt: crypto.randomBytes(8).toString('base64'),
      },
      {
        ...makeValidVaultPayload(),
        wrappingNonce: crypto.randomBytes(16).toString('base64'),
      },
      {
        ...makeValidVaultPayload(),
        encryptedVaultKey: crypto.randomBytes(32).toString('base64'),
      },
    ];

    for (const payload of invalidPayloads) {
      const res = await request(app)
        .post('/api/v1/vault/initialize')
        .set('Authorization', `Bearer ${userA.accessToken}`)
        .send(payload);
      assert.equal(res.status, 400);
      assert.equal(res.body.error.code, 'VALIDATION_ERROR');
    }
  });

  it('rejects duplicate vault initialization attempts', async () => {
    const first = await request(app)
      .post('/api/v1/vault/initialize')
      .set('Authorization', `Bearer ${userA.accessToken}`)
      .send(makeValidVaultPayload());
    assert.equal(first.status, 201);

    const second = await request(app)
      .post('/api/v1/vault/initialize')
      .set('Authorization', `Bearer ${userA.accessToken}`)
      .send(makeValidVaultPayload());
    assert.equal(second.status, 409);
    assert.equal(second.body.error.code, 'VAULT_ALREADY_INITIALIZED');

    const count = await Vault.countDocuments({ userId: userA.userId });
    assert.equal(count, 1);
  });

  it('handles concurrent initialization requests safely with unique index enforcement', async () => {
    const responses = await Promise.all(
      Array.from({ length: 5 }, () =>
        request(app)
          .post('/api/v1/vault/initialize')
          .set('Authorization', `Bearer ${userA.accessToken}`)
          .send(makeValidVaultPayload()),
      ),
    );

    const created = responses.filter((r) => r.status === 201);
    const conflicts = responses.filter(
      (r) => r.status === 409 && r.body.error.code === 'VAULT_ALREADY_INITIALIZED',
    );

    assert.equal(created.length, 1);
    assert.equal(conflicts.length, 4);

    const count = await Vault.countDocuments({ userId: userA.userId });
    assert.equal(count, 1);
  });
});

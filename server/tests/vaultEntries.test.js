import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, beforeEach, describe, it } from 'node:test';
import mongoose from 'mongoose';
import request from 'supertest';

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/umbra_vault_entries_test';
process.env.CLIENT_ORIGIN = 'http://localhost:5173';
process.env.JWT_ACCESS_SECRET = 'entries-test-access-secret-at-least-32-chars';
process.env.JWT_REFRESH_SECRET = 'entries-test-refresh-secret-distinct-32-chars';
process.env.COOKIE_SECURE = 'false';
process.env.AUTH_LOGIN_RATE_LIMIT_MAX = '100';
process.env.AUTH_REGISTER_RATE_LIMIT_MAX = '100';
process.env.VAULT_INIT_RATE_LIMIT_MAX = '100';
process.env.VAULT_ENTRIES_RATE_LIMIT_MAX = '500';

const { default: app } = await import('../src/app.js');
const { default: env } = await import('../src/config/env.js');
const { default: User } = await import('../src/models/user.model.js');
const { default: RefreshToken } = await import('../src/models/refreshToken.model.js');
const { default: Vault } = await import('../src/models/vault.model.js');
const { default: VaultEntry } = await import('../src/models/vaultEntry.model.js');

function makeValidVaultInitPayload() {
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

function makeValidEntryPayload(byteLength = 96) {
  return {
    encryptedData: crypto.randomBytes(byteLength).toString('base64'),
    nonce: crypto.randomBytes(12).toString('base64'),
    cryptoVersion: 1,
  };
}

async function setupInitializedUser(email, displayName, password) {
  const regRes = await request(app).post('/api/v1/auth/register').send({
    email,
    displayName,
    password,
  });
  const loginRes = await request(app).post('/api/v1/auth/login').send({
    email,
    password,
  });
  const accessToken = loginRes.body.accessToken;
  await request(app)
    .post('/api/v1/vault/initialize')
    .set('Authorization', `Bearer ${accessToken}`)
    .send(makeValidVaultInitPayload());

  return {
    userId: regRes.body.user.id,
    accessToken,
  };
}

describe('Milestone 2.4: Secure Vault Entries API', () => {
  let userA;
  let userB;

  before(async () => {
    await mongoose.connect(env.mongoUri, { autoIndex: true });
    await User.syncIndexes();
    await RefreshToken.syncIndexes();
    await Vault.syncIndexes();
    await VaultEntry.syncIndexes();
  });

  beforeEach(async () => {
    await VaultEntry.deleteMany({});
    await Vault.deleteMany({});
    await RefreshToken.deleteMany({});
    await User.deleteMany({});

    userA = await setupInitializedUser('alice@umbra.dev', 'Alice', 'AliceStrongPass!123');
    userB = await setupInitializedUser('bob@umbra.dev', 'Bob', 'BobStrongPass!456');
  });

  after(async () => {
    await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
  });

  it('rejects unauthenticated requests to vault entry and metadata endpoints', async () => {
    const fakeId = new mongoose.Types.ObjectId().toString();

    assert.equal((await request(app).get('/api/v1/vault/metadata')).status, 401);
    assert.equal(
      (await request(app).post('/api/v1/vault/entries').send(makeValidEntryPayload())).status,
      401,
    );
    assert.equal((await request(app).get('/api/v1/vault/entries')).status, 401);
    assert.equal((await request(app).get(`/api/v1/vault/entries/${fakeId}`)).status, 401);
    assert.equal(
      (await request(app).put(`/api/v1/vault/entries/${fakeId}`).send(makeValidEntryPayload()))
        .status,
      401,
    );
    assert.equal((await request(app).delete(`/api/v1/vault/entries/${fakeId}`)).status, 401);
  });

  it('creates, retrieves, updates, and deletes encrypted entries storing only binary ciphertext', async () => {
    const createPayload = makeValidEntryPayload(128);
    const createRes = await request(app)
      .post('/api/v1/vault/entries')
      .set('Authorization', `Bearer ${userA.accessToken}`)
      .send(createPayload);

    assert.equal(createRes.status, 201);
    const entryId = createRes.body.entry.id;
    assert.ok(entryId);
    assert.equal(createRes.body.entry.encryptedData, createPayload.encryptedData);
    assert.equal(createRes.body.entry.nonce, createPayload.nonce);
    assert.equal(createRes.body.entry.cryptoVersion, 1);
    assert.equal(createRes.body.entry.userId, undefined);

    // Inspect MongoDB document directly to confirm Buffer storage and no plaintext fields.
    const rawDoc = await VaultEntry.findById(entryId);
    assert.ok(rawDoc);
    assert.equal(Buffer.isBuffer(rawDoc.encryptedData), true);
    assert.equal(Buffer.isBuffer(rawDoc.nonce), true);
    assert.equal(rawDoc.title, undefined);
    assert.equal(rawDoc.username, undefined);
    assert.equal(rawDoc.password, undefined);
    assert.equal(rawDoc.website, undefined);
    assert.equal(rawDoc.notes, undefined);

    // GET single entry
    const getRes = await request(app)
      .get(`/api/v1/vault/entries/${entryId}`)
      .set('Authorization', `Bearer ${userA.accessToken}`);
    assert.equal(getRes.status, 200);
    assert.equal(getRes.body.entry.id, entryId);

    // PUT update entry with fresh ciphertext and nonce
    const updatePayload = makeValidEntryPayload(160);
    const updateRes = await request(app)
      .put(`/api/v1/vault/entries/${entryId}`)
      .set('Authorization', `Bearer ${userA.accessToken}`)
      .send(updatePayload);
    assert.equal(updateRes.status, 200);
    assert.equal(updateRes.body.entry.encryptedData, updatePayload.encryptedData);
    assert.equal(updateRes.body.entry.nonce, updatePayload.nonce);

    // DELETE entry
    const deleteRes = await request(app)
      .delete(`/api/v1/vault/entries/${entryId}`)
      .set('Authorization', `Bearer ${userA.accessToken}`);
    assert.equal(deleteRes.status, 200);
    assert.deepEqual(deleteRes.body, { deleted: true, id: entryId });

    const afterDelete = await request(app)
      .get(`/api/v1/vault/entries/${entryId}`)
      .set('Authorization', `Bearer ${userA.accessToken}`);
    assert.equal(afterDelete.status, 404);
  });

  it('rejects plaintext fields, invalid Base64/lengths, and unsupported cryptoVersion', async () => {
    const invalidPayloads = [
      { ...makeValidEntryPayload(), title: 'GitHub' },
      { ...makeValidEntryPayload(), password: 'PlaintextPassword123!' },
      { ...makeValidEntryPayload(), username: 'user@example.com' },
      { ...makeValidEntryPayload(), userId: userB.userId },
      { ...makeValidEntryPayload(), encryptedData: 'not-valid-base64!!!' },
      { ...makeValidEntryPayload(), encryptedData: crypto.randomBytes(8).toString('base64') },
      { ...makeValidEntryPayload(), nonce: crypto.randomBytes(16).toString('base64') },
      { ...makeValidEntryPayload(), cryptoVersion: 99 },
    ];

    for (const payload of invalidPayloads) {
      const res = await request(app)
        .post('/api/v1/vault/entries')
        .set('Authorization', `Bearer ${userA.accessToken}`)
        .send(payload);
      assert.equal(res.status, 400);
      assert.equal(res.body.error.code, 'VALIDATION_ERROR');
    }
  });

  it('strictly isolates entries between users and returns safe 404 for cross-user access', async () => {
    const createA = await request(app)
      .post('/api/v1/vault/entries')
      .set('Authorization', `Bearer ${userA.accessToken}`)
      .send(makeValidEntryPayload());
    const entryAId = createA.body.entry.id;

    await request(app)
      .post('/api/v1/vault/entries')
      .set('Authorization', `Bearer ${userB.accessToken}`)
      .send(makeValidEntryPayload());

    const listB = await request(app)
      .get('/api/v1/vault/entries')
      .set('Authorization', `Bearer ${userB.accessToken}`);
    assert.equal(listB.status, 200);
    assert.equal(listB.body.entries.length, 1);
    assert.notEqual(listB.body.entries[0].id, entryAId);

    const getRes = await request(app)
      .get(`/api/v1/vault/entries/${entryAId}`)
      .set('Authorization', `Bearer ${userB.accessToken}`);
    assert.equal(getRes.status, 404);
    assert.equal(getRes.body.error.code, 'ENTRY_NOT_FOUND');

    const updateRes = await request(app)
      .put(`/api/v1/vault/entries/${entryAId}`)
      .set('Authorization', `Bearer ${userB.accessToken}`)
      .send(makeValidEntryPayload());
    assert.equal(updateRes.status, 404);
    assert.equal(updateRes.body.error.code, 'ENTRY_NOT_FOUND');

    const deleteRes = await request(app)
      .delete(`/api/v1/vault/entries/${entryAId}`)
      .set('Authorization', `Bearer ${userB.accessToken}`);
    assert.equal(deleteRes.status, 404);
    assert.equal(deleteRes.body.error.code, 'ENTRY_NOT_FOUND');
  });

  it('handles malformed entry IDs safely with 404', async () => {
    const res = await request(app)
      .get('/api/v1/vault/entries/not-a-valid-object-id')
      .set('Authorization', `Bearer ${userA.accessToken}`);
    assert.equal(res.status, 404);
    assert.equal(res.body.error.code, 'ENTRY_NOT_FOUND');
  });

  it('supports pagination on GET /api/v1/vault/entries', async () => {
    for (let i = 0; i < 5; i += 1) {
      await request(app)
        .post('/api/v1/vault/entries')
        .set('Authorization', `Bearer ${userA.accessToken}`)
        .send(makeValidEntryPayload());
    }

    const page1 = await request(app)
      .get('/api/v1/vault/entries?page=1&limit=2')
      .set('Authorization', `Bearer ${userA.accessToken}`);
    assert.equal(page1.status, 200);
    assert.equal(page1.body.entries.length, 2);
    assert.equal(page1.body.pagination.total, 5);
    assert.equal(page1.body.pagination.totalPages, 3);

    const page3 = await request(app)
      .get('/api/v1/vault/entries?page=3&limit=2')
      .set('Authorization', `Bearer ${userA.accessToken}`);
    assert.equal(page3.status, 200);
    assert.equal(page3.body.entries.length, 1);
  });

  it('returns only non-secret unlock metadata from GET /api/v1/vault/metadata', async () => {
    const res = await request(app)
      .get('/api/v1/vault/metadata')
      .set('Authorization', `Bearer ${userA.accessToken}`);

    assert.equal(res.status, 200);
    assert.equal(res.body.cryptoVersion, 1);
    assert.equal(res.body.kdfAlgorithm, 'Argon2id');
    assert.equal(res.body.encryptionAlgorithm, 'AES-256-GCM');
    assert.ok(res.body.kdfSalt);
    assert.ok(res.body.encryptedVaultKey);
    assert.ok(res.body.wrappingNonce);
    assert.equal(res.body.masterPassword, undefined);
    assert.equal(res.body.vaultKey, undefined);
  });
});

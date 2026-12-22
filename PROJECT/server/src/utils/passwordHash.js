import { hash, verify } from '@node-rs/argon2';

// @node-rs/argon2 Algorithm.Argon2id = 2 (constant avoids CJS/ESM enum interop issues).
const ARGON2ID_ALGORITHM = 2;

const ARGON2_OPTIONS = Object.freeze({
  algorithm: ARGON2ID_ALGORITHM,
  memoryCost: 65536, // 64 MiB
  timeCost: 3,
  parallelism: 1,
});

// Precomputed dummy hash used when a login email is not found,
// reducing timing differences between known and unknown emails.
const dummyHashPromise = hash('umbra-timing-normalization-placeholder', ARGON2_OPTIONS);

export async function hashPassword(plainPassword) {
  return hash(plainPassword, ARGON2_OPTIONS);
}

export async function verifyPassword(passwordHash, plainPassword) {
  return verify(passwordHash, plainPassword, ARGON2_OPTIONS);
}

export async function verifyDummyPassword(plainPassword) {
  const dummyHash = await dummyHashPromise;
  await verify(dummyHash, plainPassword, ARGON2_OPTIONS);
  return false;
}

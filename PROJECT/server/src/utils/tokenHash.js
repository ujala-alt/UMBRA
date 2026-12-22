import crypto from 'node:crypto';

export function hashToken(rawToken) {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export function generateFamilyId() {
  return crypto.randomUUID();
}

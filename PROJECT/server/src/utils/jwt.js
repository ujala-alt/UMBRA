import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import env from '../config/env.js';

const JWT_ALGORITHM = 'HS256';
const ACCESS_TOKEN_TYPE = 'access';
const REFRESH_TOKEN_TYPE = 'refresh';

function createInvalidTokenError(message) {
  const error = new Error(message);
  error.name = 'JsonWebTokenError';
  return error;
}

export function generateAccessToken({ userId, jti = crypto.randomUUID() }) {
  const payload = {
    sub: userId.toString(),
    jti,
    typ: ACCESS_TOKEN_TYPE,
  };

  return jwt.sign(payload, env.jwtAccessSecret, {
    algorithm: JWT_ALGORITHM,
    issuer: env.jwtIssuer,
    audience: env.jwtAudience,
    expiresIn: env.jwtAccessExpiresIn,
  });
}

export function generateRefreshToken({ userId, familyId, jti = crypto.randomUUID() }) {
  const payload = {
    sub: userId.toString(),
    jti,
    fid: familyId,
    typ: REFRESH_TOKEN_TYPE,
  };

  const token = jwt.sign(payload, env.jwtRefreshSecret, {
    algorithm: JWT_ALGORITHM,
    issuer: env.jwtIssuer,
    audience: env.jwtAudience,
    expiresIn: env.jwtRefreshExpiresIn,
  });

  // Read exact expiration from the signed JWT so DB TTL and cookie maxAge stay synchronized.
  const decoded = jwt.decode(token);
  const expiresAt = new Date(decoded.exp * 1000);

  return { token, jti, expiresAt };
}

export function verifyAccessToken(token) {
  const decoded = jwt.verify(token, env.jwtAccessSecret, {
    algorithms: [JWT_ALGORITHM],
    issuer: env.jwtIssuer,
    audience: env.jwtAudience,
  });

  if (
    typeof decoded !== 'object' ||
    decoded === null ||
    decoded.typ !== ACCESS_TOKEN_TYPE ||
    typeof decoded.sub !== 'string' ||
    typeof decoded.jti !== 'string'
  ) {
    throw createInvalidTokenError('Invalid access token claims');
  }

  return decoded;
}

export function verifyRefreshToken(token) {
  const decoded = jwt.verify(token, env.jwtRefreshSecret, {
    algorithms: [JWT_ALGORITHM],
    issuer: env.jwtIssuer,
    audience: env.jwtAudience,
  });

  if (
    typeof decoded !== 'object' ||
    decoded === null ||
    decoded.typ !== REFRESH_TOKEN_TYPE ||
    typeof decoded.sub !== 'string' ||
    typeof decoded.jti !== 'string' ||
    typeof decoded.fid !== 'string'
  ) {
    throw createInvalidTokenError('Invalid refresh token claims');
  }

  return decoded;
}

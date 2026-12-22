import * as refreshTokenRepository from '../repositories/refreshToken.repository.js';
import * as userRepository from '../repositories/user.repository.js';
import { AppError } from '../utils/AppError.js';
import {
  generateAccessToken,
  generateRefreshToken,
  verifyRefreshToken,
} from '../utils/jwt.js';
import { verifyDummyPassword, verifyPassword } from '../utils/passwordHash.js';
import { generateFamilyId, hashToken } from '../utils/tokenHash.js';
import { formatPublicUser } from './user.service.js';

function decodeAndVerifyRefreshJwt(rawRefreshToken) {
  try {
    return verifyRefreshToken(rawRefreshToken);
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      throw new AppError('Refresh token has expired', 401, 'REFRESH_TOKEN_EXPIRED');
    }
    throw new AppError('Invalid refresh token', 401, 'INVALID_REFRESH_TOKEN');
  }
}

export async function login({ email, password, userAgent, ipAddress }) {
  const user = await userRepository.findByEmailWithPassword(email);

  if (!user) {
    // Execute a dummy Argon2id check so unknown emails do not respond noticeably faster.
    await verifyDummyPassword(password);
    throw new AppError('Invalid email or password', 401, 'INVALID_CREDENTIALS');
  }

  const isPasswordValid = await verifyPassword(user.passwordHash, password);
  if (!isPasswordValid || user.accountStatus !== 'active') {
    throw new AppError('Invalid email or password', 401, 'INVALID_CREDENTIALS');
  }

  const familyId = generateFamilyId();
  const accessToken = generateAccessToken({ userId: user._id });
  const { token: refreshToken, expiresAt } = generateRefreshToken({
    userId: user._id,
    familyId,
  });

  await refreshTokenRepository.createRefreshToken({
    userId: user._id,
    tokenHash: hashToken(refreshToken),
    familyId,
    expiresAt,
    userAgent,
    ipAddress,
  });

  return {
    user: formatPublicUser(user),
    accessToken,
    refreshToken,
    refreshTokenExpiresAt: expiresAt,
  };
}

export async function rotateRefreshToken({ rawRefreshToken, userAgent, ipAddress }) {
  if (!rawRefreshToken) {
    throw new AppError('Refresh token is missing', 401, 'REFRESH_TOKEN_MISSING');
  }

  const claims = decodeAndVerifyRefreshJwt(rawRefreshToken);
  const presentedHash = hashToken(rawRefreshToken);
  const existingToken = await refreshTokenRepository.findByTokenHash(presentedHash);

  if (!existingToken) {
    throw new AppError('Invalid refresh token', 401, 'INVALID_REFRESH_TOKEN');
  }

  // Defense in depth: confirm stored session metadata matches signed JWT claims.
  if (
    existingToken.user.toString() !== claims.sub ||
    existingToken.familyId !== claims.fid
  ) {
    await refreshTokenRepository.revokeFamily(existingToken.familyId, 'reuse_detected');
    throw new AppError('Invalid refresh token', 401, 'INVALID_REFRESH_TOKEN');
  }

  // Re-presenting an already-revoked token signals possible token theft/replay.
  // Revoke the entire session family to contain compromise.
  if (existingToken.revokedAt) {
    await refreshTokenRepository.revokeFamily(existingToken.familyId, 'reuse_detected');
    throw new AppError('Refresh token has been revoked', 401, 'REFRESH_TOKEN_REUSED');
  }

  if (existingToken.expiresAt <= new Date()) {
    await refreshTokenRepository.consumeActiveToken(existingToken._id, 'expired');
    throw new AppError('Refresh token has expired', 401, 'REFRESH_TOKEN_EXPIRED');
  }

  const user = await userRepository.findById(existingToken.user);
  if (!user || user.accountStatus !== 'active') {
    await refreshTokenRepository.revokeFamily(existingToken.familyId, 'account_unavailable');
    throw new AppError('Authentication failed', 401, 'ACCOUNT_UNAVAILABLE');
  }

  const { token: newRefreshToken, expiresAt: newExpiresAt } = generateRefreshToken({
    userId: user._id,
    familyId: existingToken.familyId,
  });

  const rotationResult = await refreshTokenRepository.rotateTokenAtomically({
    currentTokenId: existingToken._id,
    familyId: existingToken.familyId,
    userId: user._id,
    newTokenHash: hashToken(newRefreshToken),
    newExpiresAt,
    userAgent,
    ipAddress,
  });

  // Lost a concurrent rotation race -> treat as reuse and revoke entire session family.
  if (!rotationResult.rotated) {
    await refreshTokenRepository.revokeFamily(existingToken.familyId, 'reuse_detected');
    throw new AppError('Refresh token has been revoked', 401, 'REFRESH_TOKEN_REUSED');
  }

  return {
    user: formatPublicUser(user),
    accessToken: generateAccessToken({ userId: user._id }),
    refreshToken: newRefreshToken,
    refreshTokenExpiresAt: newExpiresAt,
  };
}

export async function logout({ rawRefreshToken }) {
  if (!rawRefreshToken) {
    return;
  }

  const tokenHash = hashToken(rawRefreshToken);
  const existingToken = await refreshTokenRepository.findByTokenHash(tokenHash);

  if (existingToken) {
    await refreshTokenRepository.revokeFamily(existingToken.familyId, 'logout');
  }
}

export async function logoutAll({ userId }) {
  await refreshTokenRepository.revokeAllForUser(userId, 'logout_all');
}

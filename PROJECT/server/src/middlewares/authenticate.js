import * as userRepository from '../repositories/user.repository.js';
import { AppError } from '../utils/AppError.js';
import { asyncHandler } from '../utils/asyncHandler.js';
import { verifyAccessToken } from '../utils/jwt.js';

export const authenticate = asyncHandler(async (req, _res, next) => {
  const authHeader = req.get('authorization');

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    throw new AppError('Authentication required', 401, 'AUTH_REQUIRED');
  }

  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    throw new AppError('Authentication required', 401, 'AUTH_REQUIRED');
  }

  const payload = verifyAccessToken(token);
  const user = await userRepository.findById(payload.sub);

  if (!user || user.accountStatus !== 'active') {
    throw new AppError('Authentication failed', 401, 'INVALID_TOKEN');
  }

  // Attach a safe public user object (never passwordHash) and verified token claims.
  req.user = {
    id: user._id.toString(),
    email: user.email,
    displayName: user.displayName,
    role: user.role,
    vaultInitialized: user.vaultInitialized,
    createdAt: user.createdAt,
  };
  req.auth = {
    userId: payload.sub,
    jti: payload.jti,
  };

  next();
});

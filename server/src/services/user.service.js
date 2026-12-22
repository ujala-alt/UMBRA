import * as userRepository from '../repositories/user.repository.js';
import { AppError } from '../utils/AppError.js';
import { hashPassword } from '../utils/passwordHash.js';

const DUPLICATE_REGISTRATION_MESSAGE =
  'Unable to complete registration with the provided credentials';

export function formatPublicUser(user) {
  return {
    id: user._id.toString(),
    email: user.email,
    displayName: user.displayName,
    role: user.role,
    vaultInitialized: user.vaultInitialized,
    createdAt: user.createdAt,
  };
}

export async function registerUser({ email, displayName, password }) {
  const normalizedEmail = userRepository.normalizeEmail(email);

  const existingUser = await userRepository.findByEmail(normalizedEmail);
  if (existingUser) {
    throw new AppError(DUPLICATE_REGISTRATION_MESSAGE, 409, 'REGISTRATION_CONFLICT');
  }

  const passwordHash = await hashPassword(password);

  try {
    const user = await userRepository.createUser({
      email: normalizedEmail,
      displayName,
      passwordHash,
    });

    return formatPublicUser(user);
  } catch (error) {
    // Handle concurrent duplicate registration hitting MongoDB's unique email index.
    if (error.code === 11000) {
      throw new AppError(DUPLICATE_REGISTRATION_MESSAGE, 409, 'REGISTRATION_CONFLICT');
    }
    throw error;
  }
}

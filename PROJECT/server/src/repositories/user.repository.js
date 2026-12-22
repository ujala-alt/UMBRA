import mongoose from 'mongoose';
import User from '../models/user.model.js';

export function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

export async function findById(id) {
  if (!mongoose.isValidObjectId(id)) {
    return null;
  }
  return User.findById(id);
}

export async function findByEmail(email) {
  return User.findOne({ email: normalizeEmail(email) });
}

export async function findByEmailWithPassword(email) {
  return User.findOne({ email: normalizeEmail(email) }).select('+passwordHash');
}

export async function createUser({ email, displayName, passwordHash }) {
  return User.create({
    email: normalizeEmail(email),
    displayName: displayName.trim(),
    passwordHash,
  });
}

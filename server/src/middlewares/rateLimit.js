import { rateLimit } from 'express-rate-limit';
import env from '../config/env.js';

export function createRateLimiter({ windowMs, max, code = 'RATE_LIMITED', message }) {
  return rateLimit({
    windowMs,
    limit: max,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler(_req, res) {
      res.status(429).json({
        error: {
          code,
          message,
        },
      });
    },
  });
}

export const registerRateLimiter = createRateLimiter({
  windowMs: env.authRateLimitWindowMs,
  max: env.authRegisterRateLimitMax,
  code: 'REGISTER_RATE_LIMITED',
  message: 'Too many registration attempts. Please try again later.',
});

export const loginRateLimiter = createRateLimiter({
  windowMs: env.authRateLimitWindowMs,
  max: env.authLoginRateLimitMax,
  code: 'LOGIN_RATE_LIMITED',
  message: 'Too many login attempts. Please try again later.',
});

export const refreshRateLimiter = createRateLimiter({
  windowMs: env.authRateLimitWindowMs,
  max: env.authRefreshRateLimitMax,
  code: 'REFRESH_RATE_LIMITED',
  message: 'Too many token refresh attempts. Please try again later.',
});

export const vaultInitRateLimiter = createRateLimiter({
  windowMs: env.authRateLimitWindowMs,
  max: Number(process.env.VAULT_INIT_RATE_LIMIT_MAX) || 10,
  code: 'VAULT_INIT_RATE_LIMITED',
  message: 'Too many vault initialization attempts. Please try again later.',
});

export const vaultEntriesRateLimiter = createRateLimiter({
  windowMs: env.authRateLimitWindowMs,
  max: Number(process.env.VAULT_ENTRIES_RATE_LIMIT_MAX) || 300,
  code: 'VAULT_RATE_LIMITED',
  message: 'Too many vault requests. Please try again later.',
});

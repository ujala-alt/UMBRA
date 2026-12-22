import dotenv from 'dotenv';

dotenv.config();

const requiredEnvVars = ['MONGODB_URI', 'JWT_ACCESS_SECRET', 'JWT_REFRESH_SECRET'];

for (const key of requiredEnvVars) {
  if (!process.env[key]) {
    throw new Error(`Missing required environment variable: ${key}`);
  }
}

if (process.env.JWT_ACCESS_SECRET.length < 32) {
  throw new Error('JWT_ACCESS_SECRET must be at least 32 characters long');
}

if (process.env.JWT_REFRESH_SECRET.length < 32) {
  throw new Error('JWT_REFRESH_SECRET must be at least 32 characters long');
}

if (process.env.JWT_ACCESS_SECRET === process.env.JWT_REFRESH_SECRET) {
  throw new Error('JWT_ACCESS_SECRET and JWT_REFRESH_SECRET must be different secrets');
}

const nodeEnv = process.env.NODE_ENV || 'development';
const isProduction = nodeEnv === 'production';

const allowedOrigins = (process.env.CLIENT_ORIGIN || 'http://localhost:5173')
  .split(',')
  .map((origin) => origin.trim())
  .filter(Boolean);

const validSameSiteValues = ['strict', 'lax', 'none'];
const cookieSameSite = (process.env.COOKIE_SAME_SITE || 'strict').trim().toLowerCase();
if (!validSameSiteValues.includes(cookieSameSite)) {
  throw new Error(`Invalid COOKIE_SAME_SITE value. Allowed: ${validSameSiteValues.join(', ')}`);
}

const cookieSecure =
  process.env.COOKIE_SECURE !== undefined
    ? process.env.COOKIE_SECURE === 'true'
    : isProduction;

if (isProduction && !cookieSecure) {
  throw new Error('COOKIE_SECURE must be true in production environments');
}

if (cookieSameSite === 'none' && !cookieSecure) {
  throw new Error('COOKIE_SECURE must be true when COOKIE_SAME_SITE is "none"');
}

const env = Object.freeze({
  nodeEnv,
  isProduction,
  port: Number(process.env.PORT) || 5000,
  mongoUri: process.env.MONGODB_URI,
  allowedOrigins,
  jsonBodyLimit: process.env.JSON_BODY_LIMIT || '2mb',

  jwtAccessSecret: process.env.JWT_ACCESS_SECRET,
  jwtAccessExpiresIn: process.env.JWT_ACCESS_EXPIRES_IN || '15m',
  jwtRefreshSecret: process.env.JWT_REFRESH_SECRET,
  jwtRefreshExpiresIn: process.env.JWT_REFRESH_EXPIRES_IN || '7d',
  jwtIssuer: process.env.JWT_ISSUER || 'umbra-api',
  jwtAudience: process.env.JWT_AUDIENCE || 'umbra-client',

  refreshCookieName: process.env.REFRESH_COOKIE_NAME || 'umbra_rt',
  cookieSecure,
  cookieSameSite,

  authRateLimitWindowMs: Number(process.env.AUTH_RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000,
  authRegisterRateLimitMax: Number(process.env.AUTH_REGISTER_RATE_LIMIT_MAX) || 10,
  authLoginRateLimitMax: Number(process.env.AUTH_LOGIN_RATE_LIMIT_MAX) || 15,
  authRefreshRateLimitMax: Number(process.env.AUTH_REFRESH_RATE_LIMIT_MAX) || 40,
});

export default env;

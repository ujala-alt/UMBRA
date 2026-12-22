import env from '../config/env.js';
import * as authService from '../services/auth.service.js';
import { asyncHandler } from '../utils/asyncHandler.js';

const REFRESH_COOKIE_PATH = '/api/v1/auth';

function getRefreshCookieOptions(expiresAt) {
  const options = {
    httpOnly: true,
    secure: env.cookieSecure,
    sameSite: env.cookieSameSite,
    path: REFRESH_COOKIE_PATH,
  };

  if (expiresAt instanceof Date) {
    options.maxAge = Math.max(0, expiresAt.getTime() - Date.now());
  }

  return options;
}

function clearRefreshCookie(res) {
  res.clearCookie(env.refreshCookieName, {
    httpOnly: true,
    secure: env.cookieSecure,
    sameSite: env.cookieSameSite,
    path: REFRESH_COOKIE_PATH,
  });
}

function extractRequestMeta(req) {
  return {
    userAgent: req.get('user-agent') || null,
    ipAddress: req.ip || null,
  };
}

export const login = asyncHandler(async (req, res) => {
  const { email, password } = req.validatedBody;
  const result = await authService.login({
    email,
    password,
    ...extractRequestMeta(req),
  });

  res.cookie(
    env.refreshCookieName,
    result.refreshToken,
    getRefreshCookieOptions(result.refreshTokenExpiresAt),
  );

  res.status(200).json({
    user: result.user,
    accessToken: result.accessToken,
  });
});

export const refresh = asyncHandler(async (req, res) => {
  const rawRefreshToken = req.cookies?.[env.refreshCookieName];

  try {
    const result = await authService.rotateRefreshToken({
      rawRefreshToken,
      ...extractRequestMeta(req),
    });

    res.cookie(
      env.refreshCookieName,
      result.refreshToken,
      getRefreshCookieOptions(result.refreshTokenExpiresAt),
    );

    res.status(200).json({
      user: result.user,
      accessToken: result.accessToken,
    });
  } catch (error) {
    clearRefreshCookie(res);
    throw error;
  }
});

export const logout = asyncHandler(async (req, res) => {
  const rawRefreshToken = req.cookies?.[env.refreshCookieName];
  await authService.logout({ rawRefreshToken });
  clearRefreshCookie(res);

  res.status(200).json({ message: 'Logged out successfully' });
});

export const logoutAll = asyncHandler(async (req, res) => {
  await authService.logoutAll({ userId: req.user.id });
  clearRefreshCookie(res);

  res.status(200).json({ message: 'Logged out from all sessions' });
});

export const me = asyncHandler(async (req, res) => {
  res.status(200).json({ user: req.user });
});

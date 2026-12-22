import env from '../config/env.js';
import { AppError } from '../utils/AppError.js';

const CSRF_HEADER_NAME = 'x-requested-with';
const CSRF_HEADER_VALUE = 'umbra';

// Defense-in-depth CSRF protection for cookie-authenticated endpoints (/refresh, /logout).
// 1. Blocks disallowed Origin headers when sent by a browser.
// 2. Requires a custom header that simple cross-site HTML forms cannot send and that forces CORS preflight.
export function csrfOriginCheck(req, _res, next) {
  const origin = req.get('origin');
  if (origin && !env.allowedOrigins.includes(origin)) {
    return next(new AppError('Cross-origin request denied', 403, 'CSRF_ORIGIN_DENIED'));
  }

  const customHeader = req.get(CSRF_HEADER_NAME);
  if (customHeader !== CSRF_HEADER_VALUE) {
    return next(new AppError('Missing or invalid CSRF header', 403, 'CSRF_HEADER_REQUIRED'));
  }

  return next();
}

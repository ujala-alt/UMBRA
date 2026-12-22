import { Router } from 'express';
import * as authController from '../controllers/auth.controller.js';
import * as userController from '../controllers/user.controller.js';
import { authenticate } from '../middlewares/authenticate.js';
import { csrfOriginCheck } from '../middlewares/csrfOriginCheck.js';
import {
  loginRateLimiter,
  refreshRateLimiter,
  registerRateLimiter,
} from '../middlewares/rateLimit.js';
import { validateBody } from '../middlewares/validate.js';
import {
  emptyBodySchema,
  loginSchema,
  registerSchema,
} from '../validators/auth.validator.js';

const router = Router();

router.post(
  '/register',
  registerRateLimiter,
  validateBody(registerSchema),
  userController.register,
);

router.post(
  '/login',
  loginRateLimiter,
  validateBody(loginSchema),
  authController.login,
);

router.post(
  '/refresh',
  refreshRateLimiter,
  csrfOriginCheck,
  validateBody(emptyBodySchema, { allowUndefined: true }),
  authController.refresh,
);

router.post(
  '/logout',
  csrfOriginCheck,
  validateBody(emptyBodySchema, { allowUndefined: true }),
  authController.logout,
);

router.post(
  '/logout-all',
  authenticate,
  validateBody(emptyBodySchema, { allowUndefined: true }),
  authController.logoutAll,
);

router.get('/me', authenticate, authController.me);

export default router;

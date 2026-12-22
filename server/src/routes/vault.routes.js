import { Router } from 'express';
import * as vaultController from '../controllers/vault.controller.js';
import { authenticate } from '../middlewares/authenticate.js';
import { vaultInitRateLimiter } from '../middlewares/rateLimit.js';
import { validateBody } from '../middlewares/validate.js';
import { initializeVaultSchema } from '../validators/vault.validator.js';

const router = Router();

router.get('/status', authenticate, vaultController.getStatus);

router.post(
  '/initialize',
  authenticate,
  vaultInitRateLimiter,
  validateBody(initializeVaultSchema),
  vaultController.initialize,
);

export default router;

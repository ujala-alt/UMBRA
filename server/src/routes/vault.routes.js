import { Router } from 'express';
import * as vaultController from '../controllers/vault.controller.js';
import * as vaultEntryController from '../controllers/vaultEntry.controller.js';
import { authenticate } from '../middlewares/authenticate.js';
import {
  vaultEntriesRateLimiter,
  vaultInitRateLimiter,
} from '../middlewares/rateLimit.js';
import { validateBody } from '../middlewares/validate.js';
import { initializeVaultSchema } from '../validators/vault.validator.js';
import { vaultEntryPayloadSchema } from '../validators/vaultEntry.validator.js';

const router = Router();

// Milestone 2.3 — Vault status, unlock metadata, and initialization
router.get('/status', authenticate, vaultController.getStatus);
router.get('/metadata', authenticate, vaultEntriesRateLimiter, vaultController.getMetadata);

router.post(
  '/initialize',
  authenticate,
  vaultInitRateLimiter,
  validateBody(initializeVaultSchema),
  vaultController.initialize,
);

// Milestone 2.4 — Zero-knowledge encrypted vault entry CRUD
router.post(
  '/entries',
  authenticate,
  vaultEntriesRateLimiter,
  validateBody(vaultEntryPayloadSchema),
  vaultEntryController.createEntry,
);

router.get(
  '/entries',
  authenticate,
  vaultEntriesRateLimiter,
  vaultEntryController.listEntries,
);

router.get(
  '/entries/:id',
  authenticate,
  vaultEntriesRateLimiter,
  vaultEntryController.getEntry,
);

router.put(
  '/entries/:id',
  authenticate,
  vaultEntriesRateLimiter,
  validateBody(vaultEntryPayloadSchema),
  vaultEntryController.updateEntry,
);

router.delete(
  '/entries/:id',
  authenticate,
  vaultEntriesRateLimiter,
  vaultEntryController.deleteEntry,
);

export default router;

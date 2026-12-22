import * as vaultEntryService from '../services/vaultEntry.service.js';
import { AppError } from '../utils/AppError.js';
import { asyncHandler } from '../utils/asyncHandler.js';
import { listEntriesQuerySchema } from '../validators/vaultEntry.validator.js';

export const createEntry = asyncHandler(async (req, res) => {
  const entry = await vaultEntryService.createVaultEntry({
    userId: req.user.id,
    ...req.validatedBody,
  });

  res.status(201).json({ entry });
});

export const listEntries = asyncHandler(async (req, res) => {
  const parsed = listEntriesQuerySchema.safeParse(req.query);
  if (!parsed.success) {
    const details = parsed.error.issues.map((issue) => ({
      field: issue.path.join('.') || 'query',
      message: issue.message,
    }));
    throw new AppError('Invalid pagination parameters', 400, 'VALIDATION_ERROR', details);
  }

  const result = await vaultEntryService.listVaultEntries({
    userId: req.user.id,
    page: parsed.data.page,
    limit: parsed.data.limit,
  });

  res.status(200).json(result);
});

export const getEntry = asyncHandler(async (req, res) => {
  const entry = await vaultEntryService.getVaultEntry({
    userId: req.user.id,
    entryId: req.params.id,
  });

  res.status(200).json({ entry });
});

export const updateEntry = asyncHandler(async (req, res) => {
  const entry = await vaultEntryService.updateVaultEntry({
    userId: req.user.id,
    entryId: req.params.id,
    ...req.validatedBody,
  });

  res.status(200).json({ entry });
});

export const deleteEntry = asyncHandler(async (req, res) => {
  const result = await vaultEntryService.deleteVaultEntry({
    userId: req.user.id,
    entryId: req.params.id,
  });

  res.status(200).json(result);
});

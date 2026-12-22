import * as vaultService from '../services/vault.service.js';
import { asyncHandler } from '../utils/asyncHandler.js';

export const getStatus = asyncHandler(async (req, res) => {
  const status = await vaultService.getVaultStatus(req.user.id);
  res.status(200).json(status);
});

export const getMetadata = asyncHandler(async (req, res) => {
  const metadata = await vaultService.getVaultMetadata(req.user.id);
  res.status(200).json(metadata);
});

export const initialize = asyncHandler(async (req, res) => {
  const result = await vaultService.initializeVault({
    userId: req.user.id,
    ...req.validatedBody,
  });

  res.status(201).json(result);
});

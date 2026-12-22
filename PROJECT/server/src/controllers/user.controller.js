import * as userService from '../services/user.service.js';
import { asyncHandler } from '../utils/asyncHandler.js';

export const register = asyncHandler(async (req, res) => {
  const { email, displayName, password } = req.validatedBody;
  const user = await userService.registerUser({ email, displayName, password });

  res.status(201).json({ user });
});

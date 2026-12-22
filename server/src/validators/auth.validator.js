import { z } from 'zod';

const emailSchema = z
  .string({ required_error: 'Email is required' })
  .trim()
  .toLowerCase()
  .email('Invalid email format')
  .max(254, 'Email must not exceed 254 characters');

export const registerSchema = z
  .object({
    email: emailSchema,
    displayName: z
      .string({ required_error: 'Display name is required' })
      .trim()
      .min(2, 'Display name must be at least 2 characters')
      .max(60, 'Display name must not exceed 60 characters'),
    password: z
      .string({ required_error: 'Password is required' })
      .min(10, 'Password must be at least 10 characters')
      .max(128, 'Password must not exceed 128 characters'),
  })
  .strict();

export const loginSchema = z
  .object({
    email: emailSchema,
    password: z
      .string({ required_error: 'Password is required' })
      .min(1, 'Password is required')
      .max(128, 'Password must not exceed 128 characters'),
  })
  .strict();

// Refresh and logout receive credentials via HttpOnly cookie, never request body.
export const emptyBodySchema = z.object({}).strict();

import { AppError } from '../utils/AppError.js';

export function validateBody(schema, { allowUndefined = false } = {}) {
  return function validateMiddleware(req, _res, next) {
    const input = allowUndefined ? req.body ?? {} : req.body;
    const result = schema.safeParse(input);

    if (!result.success) {
      // Never echo submitted values (e.g., passwords or tokens) back in validation errors.
      const details = result.error.issues.map((issue) => ({
        field: issue.path.join('.') || 'body',
        message: issue.message,
      }));
      return next(new AppError('Validation failed', 400, 'VALIDATION_ERROR', details));
    }

    req.validatedBody = result.data;
    return next();
  };
}

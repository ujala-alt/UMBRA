import env from '../config/env.js';

export function errorHandler(err, req, res, _next) {
  let statusCode = err.statusCode || 500;
  let code = err.code || 'INTERNAL_ERROR';
  let message = err.isOperational ? err.message : 'An unexpected error occurred';
  const details = err.isOperational ? err.details : null;

  // Handle malformed JSON request bodies sent to express.json().
  if (err.type === 'entity.parse.failed') {
    statusCode = 400;
    code = 'INVALID_JSON';
    message = 'Request body contains invalid JSON';
  }

  // Handle oversized request bodies.
  if (err.type === 'entity.too.large') {
    statusCode = 413;
    code = 'PAYLOAD_TOO_LARGE';
    message = 'Request payload exceeds the maximum allowed size';
  }

  // Centralized JWT error normalization.
  if (err.name === 'TokenExpiredError') {
    statusCode = 401;
    code = 'TOKEN_EXPIRED';
    message = 'Access token has expired';
  } else if (err.name === 'JsonWebTokenError' || err.name === 'NotBeforeError') {
    statusCode = 401;
    code = 'INVALID_TOKEN';
    message = 'Invalid access token';
  }

  // Handle Mongoose duplicate-key, validation, and invalid identifier errors safely.
  if (err.code === 11000) {
    statusCode = 409;
    code = 'CONFLICT';
    message = 'A resource with the provided details already exists';
  } else if (err.name === 'ValidationError') {
    statusCode = 400;
    code = 'VALIDATION_ERROR';
    message = 'Request data failed schema validation';
  } else if (err.name === 'CastError') {
    statusCode = 400;
    code = 'INVALID_IDENTIFIER';
    message = 'Invalid resource identifier';
  }

  if (statusCode >= 500) {
    // Never log request bodies, cookies, tokens, or Authorization headers.
    console.error(`[error] ${req.method} ${req.originalUrl}`, err.message);
  }

  const responseBody = {
    error: {
      code,
      message,
    },
  };

  if (details) {
    responseBody.error.details = details;
  }

  if (!env.isProduction && err.stack && statusCode >= 500) {
    responseBody.error.stack = err.stack;
  }

  res.status(statusCode).json(responseBody);
}

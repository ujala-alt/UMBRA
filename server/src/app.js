import cookieParser from 'cookie-parser';
import cors from 'cors';
import express from 'express';
import helmet from 'helmet';
import morgan from 'morgan';
import env from './config/env.js';
import { errorHandler } from './middlewares/errorHandler.js';
import { notFoundHandler } from './middlewares/notFound.js';
import apiV1Routes from './routes/index.js';
import { AppError } from './utils/AppError.js';

const app = express();

// Set baseline security headers.
app.use(helmet());

// Restrict browser requests to explicitly configured origins and allow credentialed cookies.
app.use(
  cors({
    origin(origin, callback) {
      // Allow requests with no Origin header (e.g., curl, health probes, server-to-server).
      if (!origin || env.allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(new AppError('Origin not allowed by CORS policy', 403, 'CORS_DENIED'));
    },
    credentials: true,
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With'],
  }),
);

// Parse JSON payloads with an explicit size limit and parse cookies for refresh tokens.
app.use(express.json({ limit: env.jsonBodyLimit }));
app.use(cookieParser());

// Request logging (morgan 'dev' logs method, path, status, and latency — never bodies/headers/cookies).
if (!env.isProduction && env.nodeEnv !== 'test') {
  app.use(morgan('dev'));
}

// Mount versioned REST API routes.
app.use('/api/v1', apiV1Routes);

// 404 and centralized error handling must be registered last.
app.use(notFoundHandler);
app.use(errorHandler);

export default app;

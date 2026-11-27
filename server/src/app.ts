import cors from 'cors';
import express, { Express, RequestHandler } from 'express';
import * as helmetModule from 'helmet';
import { zeroPiiGuard } from './middleware/piiGuard.js';
import { createApiRouter } from './routes/api.js';

const createHelmetMiddleware =
  (helmetModule as unknown as { default?: () => RequestHandler }).default ??
  (helmetModule as unknown as () => RequestHandler);

export function createApp(): Express {
  const app = express();

  app.use(createHelmetMiddleware());
  app.use(
    cors({
      origin: ['http://localhost:5173', 'http://127.0.0.1:5173'],
      methods: ['GET', 'POST'],
    })
  );
  app.use(express.json({ limit: '64kb' }));

  // Enforce zero-PII isolation across all API endpoints
  app.use('/api', zeroPiiGuard, createApiRouter());

  return app;
}

import cors from 'cors';
import express, { Express } from 'express';
import helmet from 'helmet';
import { zeroPiiGuard } from './middleware/piiGuard.js';
import { createApiRouter } from './routes/api.js';

export function createApp(): Express {
  const app = express();

  app.use(helmet());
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

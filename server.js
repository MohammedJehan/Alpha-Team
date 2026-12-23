import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import fs from 'fs';
import {
  correlationIdMiddleware,
  securityHeadersMiddleware,
  corsMiddleware,
  apiRateLimiter,
} from './src/server/security/securityMiddleware.js';
import apiRouter from './src/server/controllers/apiRouter.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.set('trust proxy', 1);

app.use(correlationIdMiddleware);
app.use(securityHeadersMiddleware);
app.use(corsMiddleware);
app.use(express.json({ limit: '100kb' }));

// Health check endpoint
app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'securebank-modular-monolith',
    timestamp: new Date().toISOString(),
  });
});

// Mount Modular Monolith REST API
app.use('/api', apiRateLimiter, apiRouter);

// Serve built frontend assets in production
const distDir = path.join(__dirname, 'dist');
if (fs.existsSync(distDir)) {
  app.use(express.static(distDir));
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api/')) return next();
    res.sendFile(path.join(distDir, 'index.html'));
  });
}

const PORT = Number(process.env.PORT) || 8080;
const HOST = process.env.K_SERVICE ? '0.0.0.0' : '127.0.0.1';

if (process.env.NODE_ENV !== 'test') {
  app.listen(PORT, HOST, () => {
    console.log(`SecureBank server listening at http://localhost:${PORT}`);
  });
}

export default app;

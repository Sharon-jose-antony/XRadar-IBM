import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const backendPort = process.env.BACKEND_PORT || '4000';
const backendHost = process.env.BACKEND_HOST || '127.0.0.1';
const frontendPort = process.env.FRONTEND_PORT || '3000';
const frontendHost = process.env.FRONTEND_HOST || '127.0.0.1';
const backendUrl = `http://${backendHost}:${backendPort}`;

const children = [
  spawn(process.execPath, [path.join(ROOT_DIR, 'backend', 'src', 'server.mjs')], {
    stdio: 'inherit',
    env: {
      ...process.env,
      BACKEND_PORT: backendPort,
      BACKEND_HOST: backendHost,
      CORS_ORIGIN: process.env.CORS_ORIGIN || `http://${frontendHost}:${frontendPort}`,
    },
  }),
  spawn(process.execPath, [path.join(ROOT_DIR, 'frontend', 'server.mjs')], {
    stdio: 'inherit',
    env: {
      ...process.env,
      FRONTEND_PORT: frontendPort,
      FRONTEND_HOST: frontendHost,
      BACKEND_URL: process.env.BACKEND_URL || backendUrl,
    },
  }),
];

let shuttingDown = false;
function shutdown(signal = 'SIGTERM') {
  if (shuttingDown) return;
  shuttingDown = true;
  for (const child of children) {
    if (!child.killed) {
      child.kill(signal);
    }
  }
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

for (const child of children) {
  child.on('exit', (code) => {
    if (!shuttingDown) {
      shutdown('SIGTERM');
      process.exit(code ?? 1);
    }
  });
}

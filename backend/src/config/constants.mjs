/**
 * Backend runtime configuration and limits.
 */
export const SERVER_CONFIG = {
  port: Number(process.env.BACKEND_PORT || process.env.PORT || 4000),
  host: process.env.BACKEND_HOST || process.env.HOST || (process.env.PORT ? '0.0.0.0' : '127.0.0.1'),
  corsOrigin: process.env.CORS_ORIGIN || '*',
  maxBodyBytes: 16384,
  historyLimit: 10,
};

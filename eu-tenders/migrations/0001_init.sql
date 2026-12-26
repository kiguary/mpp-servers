-- D1 (Free) usado apenas como store anti-replay/atómico do mppx.
-- O mppx cria estas tabelas automaticamente (CREATE TABLE IF NOT EXISTS); a migração só as deixa explícitas.
CREATE TABLE IF NOT EXISTS mppx_store (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  expires DOUBLE PRECISION
);

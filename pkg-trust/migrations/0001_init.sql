-- pkg-trust: D1 (Free) usado apenas como store atómico anti-replay do mppx.
-- O mppx cria a sua própria tabela (CREATE TABLE IF NOT EXISTS) no primeiro desafio/pagamento.
CREATE TABLE IF NOT EXISTS pkg_trust_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

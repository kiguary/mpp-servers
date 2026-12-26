-- sanctions-screen: OFAC SDN + EU FSF + UK Sanctions List cached in D1 (Free)
CREATE TABLE IF NOT EXISTS sanctions_entities (
  id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  source_ref TEXT,
  entity_type TEXT,
  primary_name TEXT NOT NULL,
  normalized_name TEXT NOT NULL,
  aliases_json TEXT,
  countries_json TEXT,
  programs_json TEXT,
  remarks TEXT,
  updated_at TEXT,
  names_norm_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_sanctions_entities_source ON sanctions_entities (source);

CREATE VIRTUAL TABLE IF NOT EXISTS sanctions_fts USING fts5(
  entity_id UNINDEXED,
  source UNINDEXED,
  name_text,
  tokenize = 'unicode61 remove_diacritics 2'
);

CREATE TABLE IF NOT EXISTS sanctions_meta (
  key TEXT PRIMARY KEY,
  value TEXT
);

-- Staging: a source is rebuilt here in small chunks and swapped atomically when complete.
CREATE TABLE IF NOT EXISTS sanctions_stage (
  id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  source_ref TEXT,
  entity_type TEXT,
  primary_name TEXT NOT NULL,
  normalized_name TEXT NOT NULL,
  aliases_json TEXT,
  countries_json TEXT,
  programs_json TEXT,
  remarks TEXT,
  updated_at TEXT,
  names_norm_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_sanctions_stage_source ON sanctions_stage (source);

-- OFAC ALT.CSV aliases (applied to staging in SQL when the SDN pass finishes).
CREATE TABLE IF NOT EXISTS sanctions_stage_alias (
  source TEXT NOT NULL,
  source_ref TEXT NOT NULL,
  alias TEXT NOT NULL,
  alias_norm TEXT NOT NULL,
  PRIMARY KEY (source, source_ref, alias_norm)
);

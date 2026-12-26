-- CISA Known Exploited Vulnerabilities (KEV) catalog cached in D1
CREATE TABLE IF NOT EXISTS kev_entries (
  cve_id TEXT PRIMARY KEY,
  vendor_project TEXT NOT NULL DEFAULT '',
  product TEXT NOT NULL DEFAULT '',
  vulnerability_name TEXT NOT NULL DEFAULT '',
  date_added TEXT NOT NULL DEFAULT '',
  due_date TEXT NOT NULL DEFAULT '',
  known_ransomware_campaign_use TEXT NOT NULL DEFAULT 'Unknown',
  short_description TEXT NOT NULL DEFAULT '',
  required_action TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kev_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

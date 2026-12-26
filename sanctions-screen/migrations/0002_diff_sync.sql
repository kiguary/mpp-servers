-- Diff-only cron sync: store a content hash so unchanged entities are never rewritten.
-- Existing production rows keep content_hash NULL; the Worker compares by hashing the
-- current columns on the first pass and does not rewrite a row unless the content changed.
-- Apply this migration on D1 `sanctions-screen-mpp` BEFORE deploying the Worker that
-- SELECTs content_hash. Screening queries do not need the new column.
ALTER TABLE sanctions_entities ADD COLUMN content_hash TEXT;

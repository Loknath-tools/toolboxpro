-- Backfill normalized auth and activation-key tables from the verified KV snapshot.
-- Safe to re-run: INSERT OR REPLACE is keyed by the original email/key.
-- Do not switch production reads/writes to D1 until live KV changes are reconciled.

INSERT OR REPLACE INTO accounts (email, record_json, auth_version, created_at)
SELECT
  substr(key, 9),
  value,
  COALESCE(CAST(json_extract(value, '$.authVersion') AS INTEGER), 0),
  COALESCE(CAST(json_extract(value, '$.createdAt') / 1000 AS INTEGER), unixepoch())
FROM app_kv
WHERE key LIKE 'account:%'
  AND json_valid(value)
  AND json_type(value) = 'object';

INSERT OR REPLACE INTO premium_keys
  (code, email, record_json, used_at, revoked_at, created_at)
SELECT
  substr(key, 5),
  lower(COALESCE(json_extract(value, '$.email'), '')),
  value,
  CASE
    WHEN json_extract(value, '$.used') = 1
    THEN CAST(COALESCE(json_extract(value, '$.usedAt'), 0) / 1000 AS INTEGER)
    ELSE NULL
  END,
  CASE
    WHEN json_extract(value, '$.revoked') = 1
    THEN CAST(COALESCE(json_extract(value, '$.revokedAt'), 0) / 1000 AS INTEGER)
    ELSE NULL
  END,
  COALESCE(CAST(json_extract(value, '$.createdAt') / 1000 AS INTEGER), unixepoch())
FROM app_kv
WHERE key LIKE 'key:%'
  AND json_valid(value)
  AND json_type(value) = 'object';

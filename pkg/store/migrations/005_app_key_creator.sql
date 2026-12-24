-- Who issued an app key, so that an operator can tell which keys to review. Empty for keys issued before this column.
ALTER TABLE app_api_keys ADD COLUMN IF NOT EXISTS created_by TEXT NOT NULL DEFAULT '';

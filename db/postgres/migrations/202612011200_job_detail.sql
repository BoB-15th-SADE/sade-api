-- What a running job reports beyond its stage and percent. A code scan writes the scanned commit (sha, committed_at,
-- author, message), the files chosen and read so far, and after reading the read method and the files it could not
-- read (counts and examples). Older rows keep NULL.
ALTER TABLE ops.jobs ADD COLUMN IF NOT EXISTS detail jsonb;

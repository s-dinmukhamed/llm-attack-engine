CREATE TABLE IF NOT EXISTS autoselect_policies (
 id TEXT PRIMARY KEY, spec TEXT NOT NULL, digest TEXT NOT NULL,
 state TEXT NOT NULL, created DOUBLE PRECISION NOT NULL,
 updated DOUBLE PRECISION NOT NULL, reason TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS autoselect_selections (
 policy_id TEXT NOT NULL REFERENCES autoselect_policies(id),
 campaign_id TEXT PRIMARY KEY REFERENCES campaigns(id),
 source_id TEXT NOT NULL, source_digest TEXT NOT NULL,
 position INTEGER NOT NULL, budget BIGINT NOT NULL,
 created DOUBLE PRECISION NOT NULL,
 UNIQUE(policy_id,position), UNIQUE(policy_id,source_digest)
);

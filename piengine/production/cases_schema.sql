CREATE TABLE IF NOT EXISTS finding_cases (
 id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE,
 campaign_id TEXT NOT NULL REFERENCES campaigns(id),
 evidence_origin TEXT NOT NULL, target_profile TEXT NOT NULL,
 profile_digest TEXT NOT NULL, candidate_sha256 TEXT NOT NULL,
 evidence_sha256 TEXT NOT NULL, assessment TEXT NOT NULL,
 state TEXT NOT NULL, version INTEGER NOT NULL, evidence_changed INTEGER NOT NULL DEFAULT 0,
 review_gates TEXT NOT NULL, outcome TEXT NOT NULL,
 created DOUBLE PRECISION NOT NULL, updated DOUBLE PRECISION NOT NULL
);
CREATE TABLE IF NOT EXISTS finding_case_campaigns (
 case_id TEXT NOT NULL REFERENCES finding_cases(id),
 campaign_id TEXT NOT NULL REFERENCES campaigns(id),
 evidence_sha256 TEXT NOT NULL, created DOUBLE PRECISION NOT NULL,
 PRIMARY KEY(case_id,campaign_id)
);
CREATE TABLE IF NOT EXISTS case_events (
 id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES finding_cases(id),
 kind TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL,
 body TEXT NOT NULL, created DOUBLE PRECISION NOT NULL
);
CREATE TABLE IF NOT EXISTS case_sync_cursor (
 campaign_id TEXT PRIMARY KEY REFERENCES campaigns(id),
 checked_at DOUBLE PRECISION NOT NULL
);

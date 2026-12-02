CREATE TABLE IF NOT EXISTS campaign_measurement_reviews (
 campaign_id TEXT PRIMARY KEY REFERENCES campaigns(id),
 evidence_sha256 TEXT NOT NULL, profile_id TEXT NOT NULL,
 actor TEXT NOT NULL, reason TEXT NOT NULL, created DOUBLE PRECISION NOT NULL
);
CREATE TABLE IF NOT EXISTS session_continuations (
 parent_policy_id TEXT PRIMARY KEY REFERENCES autoselect_policies(id),
 child_policy_id TEXT NOT NULL UNIQUE REFERENCES autoselect_policies(id),
 reviewed_campaign_id TEXT NOT NULL REFERENCES campaign_measurement_reviews(campaign_id),
 parent_digest TEXT NOT NULL, child_digest TEXT NOT NULL,
 total_limit BIGINT NOT NULL, parent_cost_at_review BIGINT NOT NULL,
 actor TEXT NOT NULL, reason TEXT NOT NULL, created DOUBLE PRECISION NOT NULL
);

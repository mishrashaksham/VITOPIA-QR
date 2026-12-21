-- VITOPIA-QR Phase 1 schema
-- Target: PostgreSQL 14+

CREATE TABLE IF NOT EXISTS passes (
    pass_id       TEXT PRIMARY KEY,
    reg_number    TEXT NOT NULL,
    holder_name   TEXT NOT NULL,
    email         TEXT NOT NULL,
    event_code    TEXT NOT NULL,
    used          BOOLEAN NOT NULL DEFAULT FALSE,
    revoked       BOOLEAN NOT NULL DEFAULT FALSE,
    used_at       TIMESTAMPTZ,
    used_lane     TEXT,
    last_scan_id  TEXT,
    email_status  TEXT NOT NULL DEFAULT 'PENDING'
                  CHECK (email_status IN ('PENDING', 'SENT', 'FAILED')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_passes_reg_number
    ON passes (reg_number);

CREATE TABLE IF NOT EXISTS scan_logs (
    log_id      BIGSERIAL PRIMARY KEY,
    pass_id     TEXT NOT NULL REFERENCES passes (pass_id) ON DELETE RESTRICT,
    scan_id     TEXT NOT NULL,
    lane_id     TEXT NOT NULL,
    action      TEXT NOT NULL
                CHECK (action IN ('GRANTED', 'RETRY', 'ALREADY_USED', 'REVOKED', 'REJECTED')),
    reason      TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_logs_pass_scan
    ON scan_logs (pass_id, scan_id);

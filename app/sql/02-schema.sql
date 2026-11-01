-- ConfTrack schema. The application role is granted only the statements it uses.
-- SR-09. The application never connects as a superuser.

CREATE TABLE app_user (
    id UUID PRIMARY KEY,
    email_lookup CHAR(64) NOT NULL UNIQUE,
    email_ciphertext BYTEA NOT NULL,
    name_ciphertext BYTEA NOT NULL,
    password_salt BYTEA NOT NULL,
    password_hash BYTEA NOT NULL,
    password_memory_kib INTEGER NOT NULL,
    password_iterations INTEGER NOT NULL,
    password_parallelism INTEGER NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    locked_until TIMESTAMPTZ,
    totp_secret_ciphertext BYTEA,
    totp_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE user_role (
    user_id UUID NOT NULL REFERENCES app_user (id),
    role TEXT NOT NULL CHECK (role IN ('AUTHOR', 'REVIEWER', 'CHAIR')),
    PRIMARY KEY (user_id, role)
);

CREATE TABLE conference (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    name TEXT NOT NULL,
    submission_deadline TIMESTAMPTZ NOT NULL
);

CREATE TABLE paper (
    id UUID PRIMARY KEY,
    track TEXT NOT NULL CHECK (track IN ('Security', 'Systems', 'Applications')),
    title_ciphertext BYTEA NOT NULL,
    abstract_ciphertext BYTEA NOT NULL,
    filename_ciphertext BYTEA NOT NULL,
    pdf_ciphertext BYTEA NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('SUBMITTED', 'UNDER_REVIEW', 'DECIDED')),
    submitted_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    decision TEXT CHECK (decision IS NULL OR decision IN ('ACCEPT', 'REJECT')),
    decided_at TIMESTAMPTZ,
    decided_by UUID REFERENCES app_user (id)
);

CREATE TABLE paper_author (
    paper_id UUID NOT NULL REFERENCES paper (id),
    user_id UUID NOT NULL REFERENCES app_user (id),
    corresponding BOOLEAN NOT NULL,
    PRIMARY KEY (paper_id, user_id)
);

CREATE TABLE assignment (
    paper_id UUID NOT NULL REFERENCES paper (id),
    reviewer_id UUID NOT NULL REFERENCES app_user (id),
    assigned_by UUID NOT NULL REFERENCES app_user (id),
    assigned_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (paper_id, reviewer_id)
);

CREATE TABLE review (
    id UUID PRIMARY KEY,
    paper_id UUID NOT NULL REFERENCES paper (id),
    reviewer_id UUID NOT NULL REFERENCES app_user (id),
    score INTEGER NOT NULL CHECK (score BETWEEN 1 AND 5),
    comment_ciphertext BYTEA NOT NULL,
    submitted_at TIMESTAMPTZ NOT NULL,
    locked BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE (paper_id, reviewer_id)
);

CREATE TABLE notification_letter (
    id UUID PRIMARY KEY,
    paper_id UUID NOT NULL UNIQUE REFERENCES paper (id),
    body_ciphertext BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE session_record (
    token_hash BYTEA PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES app_user (id),
    created_at TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_verified BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE audit_log (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    prev_mac BYTEA NOT NULL,
    row_mac BYTEA NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    at_text TEXT NOT NULL,
    actor_id UUID,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,
    detail TEXT
);

CREATE INDEX paper_author_user_idx ON paper_author (user_id);
CREATE INDEX assignment_reviewer_idx ON assignment (reviewer_id);
CREATE INDEX session_user_idx ON session_record (user_id);

INSERT INTO conference (id, name, submission_deadline)
VALUES (1, 'DACS Secure Systems 2026', TIMESTAMPTZ '2026-12-15 23:59:00+03');

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO conftrack_app;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM conftrack_app;

GRANT SELECT (
    id, email_lookup, email_ciphertext, name_ciphertext,
    password_salt, password_hash, password_memory_kib, password_iterations, password_parallelism,
    failed_attempts, locked_until, totp_secret_ciphertext, totp_confirmed, disabled, created_at
), INSERT, UPDATE (
    failed_attempts, locked_until, totp_secret_ciphertext, totp_confirmed, disabled,
    password_hash, password_salt, password_memory_kib, password_iterations, password_parallelism
) ON app_user TO conftrack_app;

GRANT SELECT, INSERT ON user_role TO conftrack_app;
GRANT SELECT ON conference TO conftrack_app;
GRANT SELECT, INSERT, UPDATE (
    title_ciphertext, abstract_ciphertext, filename_ciphertext, pdf_ciphertext,
    status, updated_at, decision, decided_at, decided_by
) ON paper TO conftrack_app;
GRANT SELECT, INSERT ON paper_author TO conftrack_app;
GRANT SELECT, INSERT ON assignment TO conftrack_app;
GRANT SELECT, INSERT, UPDATE (locked) ON review TO conftrack_app;
GRANT SELECT, INSERT ON notification_letter TO conftrack_app;
GRANT SELECT, INSERT, UPDATE (last_seen, revoked, mfa_verified) ON session_record TO conftrack_app;
GRANT SELECT, INSERT ON audit_log TO conftrack_app;
GRANT USAGE, SELECT ON SEQUENCE audit_log_id_seq TO conftrack_app;

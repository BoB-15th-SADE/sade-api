CREATE TABLE ops.framework_evidence_documents (
    id uuid PRIMARY KEY,
    filename text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('procedure', 'records', 'mixed')),
    scope text NOT NULL,
    version text NOT NULL,
    period text NOT NULL,
    sha256 text NOT NULL,
    pdf bytea NOT NULL,
    pages bytea NOT NULL,
    uploader text NOT NULL,
    uploaded_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (sha256, kind, scope, version, period)
);

CREATE TABLE ops.framework_evidence_links (
    id uuid PRIMARY KEY,
    document_id uuid NOT NULL REFERENCES ops.framework_evidence_documents(id),
    check_id text NOT NULL,
    page integer NOT NULL CHECK (page > 0),
    quote bytea NOT NULL,
    linked_by text NOT NULL,
    linked_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (document_id, check_id, page),
    UNIQUE (id, check_id)
);

CREATE TABLE ops.framework_evidence_reviews (
    check_id text NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    status text NOT NULL CHECK (status IN ('satisfied', 'unsatisfied', 'insufficient', 'not_applicable')),
    reason bytea NOT NULL,
    reviewer text NOT NULL,
    reviewed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (check_id, version)
);

CREATE TABLE ops.framework_evidence_review_links (
    check_id text NOT NULL,
    version integer NOT NULL,
    link_id uuid NOT NULL,
    PRIMARY KEY (check_id, version, link_id),
    FOREIGN KEY (check_id, version) REFERENCES ops.framework_evidence_reviews(check_id, version),
    FOREIGN KEY (link_id, check_id) REFERENCES ops.framework_evidence_links(id, check_id)
);

-- Milestone M7-3: Organization-Scoped Digital Twin Graph Persistence
-- Additive PostgreSQL schema for `sentineltwin-graph` (nodes, parallel relationships, evidence).

CREATE TABLE twin_nodes (
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL CHECK (length(btrim(node_id)) > 0),
    hostname TEXT NOT NULL,
    ip_addresses JSONB NOT NULL DEFAULT '[]'::jsonb,
    kind TEXT NOT NULL CHECK (kind IN ('endpoint', 'server', 'gateway', 'identity', 'service', 'external_endpoint')),
    trust_status TEXT NOT NULL CHECK (trust_status IN ('PENDING', 'AUTHORIZED', 'REVOKED')),
    sensor_health TEXT NOT NULL CHECK (sensor_health IN ('online', 'degraded', 'offline', 'unknown')),
    criticality SMALLINT NOT NULL CHECK (criticality BETWEEN 1 AND 5),
    risk_score DOUBLE PRECISION NOT NULL CHECK (risk_score >= 0.0 AND risk_score <= 100.0),
    severity TEXT NOT NULL,
    mitre_techniques JSONB NOT NULL DEFAULT '[]'::jsonb,
    cyberdna_anomaly BOOLEAN NOT NULL DEFAULT FALSE,
    tags JSONB NOT NULL DEFAULT '[]'::jsonb,
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (org_id, node_id),
    CHECK (last_seen >= first_seen)
);

CREATE INDEX idx_twin_nodes_org_kind ON twin_nodes (org_id, kind);
CREATE INDEX idx_twin_nodes_org_risk ON twin_nodes (org_id, risk_score DESC);

CREATE TABLE twin_relationships (
    id UUID NOT NULL,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    source_id TEXT NOT NULL CHECK (length(btrim(source_id)) > 0),
    target_id TEXT NOT NULL CHECK (length(btrim(target_id)) > 0),
    kind TEXT NOT NULL CHECK (kind IN (
        'network_flow',
        'authentication',
        'trust_boundary',
        'gateway_link',
        'peer_observation',
        'process_lateral'
    )),
    provenance TEXT NOT NULL CHECK (provenance IN ('observed', 'inferred', 'verified')),
    confidence DOUBLE PRECISION NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    protocol TEXT,
    port INTEGER CHECK (port IS NULL OR (port >= 0 AND port <= 65535)),
    observation_count BIGINT NOT NULL DEFAULT 1 CHECK (observation_count >= 1),
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (org_id, id),
    CHECK (source_id <> target_id),
    CHECK (provenance <> 'inferred' OR confidence <= 0.75),
    CHECK (last_seen >= first_seen),
    CHECK (valid_until IS NULL OR valid_until >= first_seen),
    FOREIGN KEY (org_id, source_id) REFERENCES twin_nodes (org_id, node_id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, target_id) REFERENCES twin_nodes (org_id, node_id) ON DELETE CASCADE
);

-- Exact M7-2 EdgeKey uniqueness supporting parallel relationships with distinct kind/protocol/port.
CREATE UNIQUE INDEX idx_twin_relationships_edge_key
    ON twin_relationships (
        org_id,
        source_id,
        target_id,
        kind,
        COALESCE(protocol, ''),
        COALESCE(port, -1)
    );

CREATE INDEX idx_twin_relationships_org_source ON twin_relationships (org_id, source_id);
CREATE INDEX idx_twin_relationships_org_target ON twin_relationships (org_id, target_id);
CREATE INDEX idx_twin_relationships_org_prov ON twin_relationships (org_id, provenance, confidence DESC);

CREATE TABLE twin_relationship_evidence (
    org_id UUID NOT NULL,
    relationship_id UUID NOT NULL,
    evidence_id TEXT NOT NULL CHECK (length(btrim(evidence_id)) > 0),
    source_sensor_id TEXT,
    event_id INTEGER,
    record_id BIGINT,
    observed_at TIMESTAMPTZ NOT NULL,
    summary TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (org_id, relationship_id, evidence_id),
    FOREIGN KEY (org_id, relationship_id)
        REFERENCES twin_relationships (org_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_twin_evidence_org_rel_time
    ON twin_relationship_evidence (org_id, relationship_id, observed_at DESC);

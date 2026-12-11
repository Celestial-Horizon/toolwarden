-- Database schema initialization for ToolWarden (MCP Security Proxy)
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 1. Audit log for all JSON-RPC / MCP transactions
CREATE TABLE IF NOT EXISTS mcp_audit_logs (
    id                  BIGSERIAL PRIMARY KEY,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    trace_id            UUID NOT NULL DEFAULT uuid_generate_v4(),
    session_id          TEXT NOT NULL,
    agent_id            TEXT NOT NULL DEFAULT 'unknown',
    mcp_server          TEXT NOT NULL,
    rpc_method          TEXT NOT NULL,
    tool_name           TEXT,
    direction           TEXT NOT NULL CHECK (direction IN ('request', 'response')),
    payload_sanitized   JSONB NOT NULL,
    decision            TEXT NOT NULL CHECK (decision IN ('ALLOW', 'BLOCK', 'REQUIRE_APPROVAL', 'ALERT')),
    matched_rule_id     TEXT,
    ml_risk_score       REAL,
    severity            TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    latency_total_ms    INTEGER NOT NULL DEFAULT 0,
    latency_ml_ms       INTEGER NOT NULL DEFAULT 0
);

-- Indexes for fast dashboard queries and analytics
CREATE INDEX IF NOT EXISTS idx_audit_created_at ON mcp_audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_decision_sev ON mcp_audit_logs (decision, severity, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_server_tool ON mcp_audit_logs (mcp_server, tool_name);
CREATE INDEX IF NOT EXISTS idx_audit_session ON mcp_audit_logs (session_id);
CREATE INDEX IF NOT EXISTS idx_audit_payload_gin ON mcp_audit_logs USING GIN (payload_sanitized);

-- 2. Security incidents, HITL approval queue, and Active Learning feedback
CREATE TABLE IF NOT EXISTS security_incidents (
    id                  BIGSERIAL PRIMARY KEY,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    audit_log_id        BIGINT NOT NULL REFERENCES mcp_audit_logs(id) ON DELETE CASCADE,
    status              TEXT NOT NULL DEFAULT 'open'
                        CHECK (status IN ('pending_approval', 'approved', 'rejected', 'expired', 'open', 'resolved', 'false_positive')),
    approval_token      UUID UNIQUE DEFAULT uuid_generate_v4(),
    expires_at          TIMESTAMPTZ,
    resolved_by         TEXT,
    resolved_at         TIMESTAMPTZ,
    notes               TEXT
);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON security_incidents (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_token ON security_incidents (approval_token) WHERE approval_token IS NOT NULL;

-- 3. L2 cache for ML inspection results (reduces repeated read latency to < 1 ms)
CREATE TABLE IF NOT EXISTS ml_inspection_cache (
    content_sha256      CHAR(64) PRIMARY KEY,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_accessed_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    hit_count           INTEGER NOT NULL DEFAULT 1,
    risk_score          REAL NOT NULL,
    is_injection        BOOLEAN NOT NULL,
    embedding           vector(384) -- Reserved for semantic similarity search of known attacks
);

CREATE INDEX IF NOT EXISTS idx_cache_last_accessed ON ml_inspection_cache (last_accessed_at);
-- Tokens for the REST channel (src/rest). Minted by `ais_domains api-token
-- create`; only the SHA-256 of the token is stored, so a leaked database
-- does not leak working credentials.
--
-- Each token is pinned to one organization and acts there as an org Admin,
-- narrowed by `scopes` (comma list of read, write, elevated, publish).
CREATE TABLE IF NOT EXISTS api_tokens (
  id               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  name             VARCHAR(64)     NOT NULL,
  token_hash       CHAR(64)        NOT NULL,
  organization_id  VARCHAR(64)     NOT NULL,
  scopes           VARCHAR(255)    NOT NULL,
  -- Runners this token may point hostnames at; NULL or [] means none.
  runner_ids       JSON            NULL,
  created_at       TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_used_at     TIMESTAMP       NULL DEFAULT NULL,
  revoked_at       TIMESTAMP       NULL DEFAULT NULL,
  UNIQUE KEY api_tokens_name (name),
  UNIQUE KEY api_tokens_hash (token_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

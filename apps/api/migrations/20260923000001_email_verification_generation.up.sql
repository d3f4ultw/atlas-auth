-- Serialize email-verification material with a monotonic per-user generation.
ALTER TABLE users
    ADD COLUMN email_verification_generation BIGINT NOT NULL DEFAULT 0
        CHECK (email_verification_generation >= 0);

ALTER TABLE email_verification_tokens
    ADD COLUMN generation BIGINT NOT NULL DEFAULT 0
        CHECK (generation >= 0);

-- Existing rows predate generations. Preserve their creation order once, then
-- continue with the user counter for all newly-created verification material.
WITH ranked_tokens AS (
    SELECT id,
           ROW_NUMBER() OVER (
               PARTITION BY user_id
               ORDER BY created_at, id
           )::BIGINT AS generation
    FROM email_verification_tokens
)
UPDATE email_verification_tokens AS tokens
SET generation = ranked_tokens.generation
FROM ranked_tokens
WHERE tokens.id = ranked_tokens.id;

UPDATE users
SET email_verification_generation = COALESCE(
    (
        SELECT MAX(tokens.generation)
        FROM email_verification_tokens AS tokens
        WHERE tokens.user_id = users.id
    ),
    0
);

CREATE UNIQUE INDEX email_verification_tokens_user_generation_key
    ON email_verification_tokens (user_id, generation)
    WHERE generation > 0;

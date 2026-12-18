-- =============================================================================
-- V16__disavowal_kind.sql
-- "It was not me" per notice: the single-use token of onboarding_disavowal now also belongs to the notice of an
-- added email and to the notice of a new Wallet Instance, and undoes only the action of its notice.
--   - kind: PASSKEY (every row until now: a passkey added, with what its ticket bound), EMAIL (an email added to the
--     account) or DEVICE (a Wallet Instance registered).
--   - target_email_id: the email an EMAIL row is about. ON DELETE CASCADE: if the email is removed (by the holder),
--     the link has nothing left to undo and goes with it. SET NULL would break the check below and leave a link
--     that consumes its token and does nothing.
--   - target_wallet_instance_id: the instance a DEVICE row is about. Same reasoning, same CASCADE.
-- The grants of the table do not change: new columns are covered by the table grants of V11.
-- =============================================================================

ALTER TABLE onboarding_disavowal ADD COLUMN kind VARCHAR(16) NOT NULL DEFAULT 'PASSKEY';
ALTER TABLE onboarding_disavowal ADD COLUMN target_email_id UUID REFERENCES wallet_user_email (id) ON DELETE CASCADE;
ALTER TABLE onboarding_disavowal
    ADD COLUMN target_wallet_instance_id UUID REFERENCES wallet_instance (id) ON DELETE CASCADE;

ALTER TABLE onboarding_disavowal
    ADD CONSTRAINT chk_onboarding_disavowal_kind CHECK (kind IN ('PASSKEY', 'EMAIL', 'DEVICE'));
ALTER TABLE onboarding_disavowal
    ADD CONSTRAINT chk_onboarding_disavowal_target CHECK (
        (kind = 'EMAIL' AND target_email_id IS NOT NULL AND target_wallet_instance_id IS NULL)
        OR (kind = 'DEVICE' AND target_wallet_instance_id IS NOT NULL AND target_email_id IS NULL)
        OR (kind = 'PASSKEY' AND target_email_id IS NULL AND target_wallet_instance_id IS NULL));

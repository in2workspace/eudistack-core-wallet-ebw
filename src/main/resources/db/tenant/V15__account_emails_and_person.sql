-- An account has several emails, one of them the notices email, and optionally one opaque person reference.
--   - wallet_user_email: ALL the emails of an account, the notices one included. Unique on the exact email.
--     There is no unique index on lower(email): old data may have two accounts whose emails differ only in case.
--     The service serializes the creation and the addition of an email with an advisory lock on lower(email).
--   - wallet_user.email stays and is the notices email. It is always one of the rows of wallet_user_email.
--   - wallet_user.person_ref: opaque reference of the person, unique when set.
--   - onboarding_preregistration.person_ref: the person reference the requesting system sent with the ticket.
--   - email_verification.purpose: a code asked to add an email does not serve to sign in, nor the other way round.
--   - wallet_user.first_passkey_at: when the account got its first passkey ever. Set once, never cleared. A passkey
--     registered on an account with this date is locked for 7 days even if the account has no passkey now, so
--     removing the only passkey does not open a way round the lock. Backfilled from the oldest passkey.
--   - onboarding_disavowal: what the ticket bound to an account that already existed, so "it was not me" undoes it.
--
-- Rolling deployment: an instance of the previous version may insert a wallet_user without its wallet_user_email
-- row after this migration. The lookups by email read both tables, and the account emails API adds the missing
-- row of the notices email before it works with the list.

CREATE TABLE wallet_user_email (
    id         UUID         PRIMARY KEY,
    user_id    UUID         NOT NULL REFERENCES wallet_user (id) ON DELETE CASCADE,
    email      VARCHAR(254) NOT NULL,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT uq_wallet_user_email_email UNIQUE (email)
);

CREATE INDEX idx_wallet_user_email_user ON wallet_user_email (user_id);
CREATE INDEX idx_wallet_user_email_lower ON wallet_user_email (lower(email));

INSERT INTO wallet_user_email (id, user_id, email, created_at)
SELECT gen_random_uuid(), id, email, created_at FROM wallet_user;

ALTER TABLE wallet_user ADD COLUMN person_ref VARCHAR(128);
ALTER TABLE wallet_user ADD CONSTRAINT uq_wallet_user_person_ref UNIQUE (person_ref);

ALTER TABLE wallet_user ADD COLUMN first_passkey_at TIMESTAMPTZ;
UPDATE wallet_user u SET first_passkey_at = (SELECT min(p.created_at) FROM user_passkey p WHERE p.user_id = u.id);

ALTER TABLE onboarding_preregistration ADD COLUMN person_ref VARCHAR(128);

ALTER TABLE email_verification ADD COLUMN purpose VARCHAR(16) NOT NULL DEFAULT 'sign_in';
ALTER TABLE email_verification
    ADD CONSTRAINT chk_email_verification_purpose CHECK (purpose IN ('sign_in', 'add_email'));

ALTER TABLE onboarding_disavowal ADD COLUMN bound_email_id UUID;
ALTER TABLE onboarding_disavowal ADD COLUMN person_ref_bound BOOLEAN NOT NULL DEFAULT false;

REVOKE ALL ON wallet_user_email FROM PUBLIC;

DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON wallet_user_email TO ebw_app_role;
EXCEPTION
    WHEN undefined_object THEN NULL;
END
$$;

-- EUD-15 FR-08: the first device of a new account gets the "alta completa" email, and a new account is one with no
-- passkey before the session (EUD-15 PRD, "cuenta nueva o sin passkeys"). The session that registered the first
-- passkey of its account is marked here, and the mark is copied on every rotation like the rest of the session state.
-- An account created before EUD-15 has passkeys and no device: its first device gets the new-device email.
ALTER TABLE refresh_token ADD COLUMN first_passkey BOOLEAN NOT NULL DEFAULT false;

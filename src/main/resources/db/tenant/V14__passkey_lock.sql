-- A passkey added to an account that already had one cannot remove other passkeys, revoke other devices nor
-- change emails until this moment. Null: it has every power (the first passkey of an account, and every
-- passkey that existed before this migration).
ALTER TABLE user_passkey ADD COLUMN locked_until TIMESTAMPTZ;

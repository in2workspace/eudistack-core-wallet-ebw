package com.eudistack.ebw.domain.model;

import java.time.Instant;
import java.util.UUID;

/**
 * One of the emails of an account. The notices email of the account is one of them: it is the one that equals
 * {@link WalletUser#getEmail()}.
 */
public record AccountEmail(UUID id, UUID userId, String email, Instant createdAt) {

    /** Emails an account may have, the notices one included. */
    public static final int MAX_PER_ACCOUNT = 5;

    public static AccountEmail create(UUID userId, String email) {
        return new AccountEmail(UUID.randomUUID(), userId, email, Instant.now());
    }

    public boolean isNoticesOf(WalletUser user) {
        return email.equals(user.getEmail());
    }

    /** Never prints the email: it is personal data. */
    @Override
    public String toString() {
        return "AccountEmail[id=" + id + ", userId=" + userId + ", email=[redacted]]";
    }
}

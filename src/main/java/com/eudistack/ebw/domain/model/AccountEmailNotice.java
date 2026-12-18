package com.eudistack.ebw.domain.model;

import java.time.Instant;

/**
 * Content of the email that tells the holder that the emails of the account changed. It never carries a full
 * address of the other email: {@code maskedEmail} is masked like the one of {@link OnboardingAlert}.
 *
 * @param kind        what changed
 * @param maskedEmail the other email the change is about, masked
 * @param at          when it changed
 * @param disavowalUrl single-use "it was not me" link that removes only the added email; {@code null} for the
 *                     other kinds and without {@code ebw.wallet_url}
 * @param linkExpiresAt when the link stops working, {@code null} without a link
 */
public record AccountEmailNotice(Kind kind, String maskedEmail, Instant at, String disavowalUrl,
                                 Instant linkExpiresAt) {

    public AccountEmailNotice(Kind kind, String maskedEmail, Instant at) {
        this(kind, maskedEmail, at, null, null);
    }

    /** Never prints the link: it carries the single-use token. */
    @Override
    public String toString() {
        return "AccountEmailNotice[kind=" + kind + ", maskedEmail=" + maskedEmail + ", at=" + at
                + ", disavowalUrl=[redacted], linkExpiresAt=" + linkExpiresAt + "]";
    }

    public enum Kind {
        /** An email was added to the account. Goes to every email of the account. */
        ADDED,
        /** An email was removed from the account. Goes to every email of the account. */
        REMOVED,
        /** This email is now the notices email. Goes to the new notices email. */
        NOTICES_NEW,
        /** This email is no longer the notices email. Goes to the previous notices email. */
        NOTICES_PREVIOUS,
        /** The notices email changed to another address. Goes to every other email of the account. */
        NOTICES_CHANGED
    }
}

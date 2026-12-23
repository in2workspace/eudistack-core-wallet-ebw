package com.eudistack.ebw.domain.model;

import java.time.Instant;

/**
 * Content of the email sent when a passkey is registered with an onboarding ticket (design §2.6,
 * FR-29, EUD-8 wireframes "Cuenta nueva"). It does not name the system that requested the ticket
 * (EUD-315 decision P12): the audit trail keeps it.
 *
 * @param createdAt      when the passkey was registered (the account was created, if it was)
 * @param disavowalUrl   single-use "it was not me" link
 * @param linkExpiresAt  when the link stops working
 * @param accountCreated {@code true} if the ticket created the account, {@code false} if it already
 *                       existed: the email says so (EUD-315 decision P17, provisional texts)
 * @param deviceName     name of the device whose registration sends the email (EUD-15 FR-08, AC-09);
 *                       {@code null} when a passkey was just added and no device is registered yet
 * @param walletUrl      the tenant's Wallet App, so the holder knows how to come back to it (UX CGCOM, punto 5)
 * @param lockDays       days the new passkey cannot remove other passkeys, devices nor emails; {@code 0} when
 *                       it is not locked (the first passkey of the account)
 */
public record AccountCreatedNotice(Instant createdAt, String disavowalUrl, Instant linkExpiresAt,
                                   boolean accountCreated, String deviceName, String walletUrl, int lockDays) {

    /** Never prints the link: it carries the single-use token. */
    @Override
    public String toString() {
        return "AccountCreatedNotice[createdAt=" + createdAt + ", disavowalUrl=[redacted], linkExpiresAt="
                + linkExpiresAt + ", accountCreated=" + accountCreated + ", deviceName=" + deviceName
                + ", walletUrl=" + walletUrl + ", lockDays=" + lockDays + "]";
    }
}

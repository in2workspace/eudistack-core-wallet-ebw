package com.eudistack.ebw.domain.model;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/**
 * "It was not me" token of the email sent when a passkey is registered with an onboarding
 * ticket (design §2.6). Single use, valid {@link #TTL}. Only its SHA-256 is stored.
 *
 * @param passkeyId      passkey registered with the ticket; {@code null} if the holder removed it
 * @param requestedBy    system that requested the onboarding ticket
 * @param registeredAt   when the passkey was registered
 * @param accountCreated {@code true} if the ticket created the account, {@code false} if the
 *                       account already existed without passkeys (EUD-315 decision P17)
 * @param boundEmailId   email the same ticket added to an account that already existed, {@code null} if none:
 *                       "it was not me" removes it again (never the notices email)
 * @param personRefBound whether the same ticket set the person reference of the account: "it was not me" clears it
 * @param kind           what the link undoes: only the action of its notice
 * @param targetEmailId  email an {@link Kind#EMAIL} row is about; {@code null} for the other kinds
 * @param targetWalletInstanceId Wallet Instance a {@link Kind#DEVICE} row is about; {@code null} for the other kinds
 */
public record OnboardingDisavowal(
        UUID id,
        String tokenHash,
        UUID userId,
        UUID passkeyId,
        String requestedBy,
        Instant registeredAt,
        boolean accountCreated,
        Instant expiresAt,
        Instant consumedAt,
        Instant createdAt,
        UUID boundEmailId,
        boolean personRefBound,
        Kind kind,
        UUID targetEmailId,
        UUID targetWalletInstanceId
) {

    /** What the "it was not me" link of a notice undoes. */
    public enum Kind {
        /** A passkey added (new-account and new-passkey notices): the passkey, its devices, sessions and attestations. */
        PASSKEY,
        /** An email added to the account: that email, never the notices email. */
        EMAIL,
        /** A Wallet Instance registered: that instance and its sessions. */
        DEVICE
    }

    @SuppressWarnings("java:S107")
    public OnboardingDisavowal(UUID id, String tokenHash, UUID userId, UUID passkeyId, String requestedBy,
                               Instant registeredAt, boolean accountCreated, Instant expiresAt, Instant consumedAt,
                               Instant createdAt, UUID boundEmailId, boolean personRefBound) {
        this(id, tokenHash, userId, passkeyId, requestedBy, registeredAt, accountCreated, expiresAt, consumedAt,
                createdAt, boundEmailId, personRefBound, Kind.PASSKEY, null, null);
    }

    @SuppressWarnings("java:S107")
    public OnboardingDisavowal(UUID id, String tokenHash, UUID userId, UUID passkeyId, String requestedBy,
                               Instant registeredAt, boolean accountCreated, Instant expiresAt, Instant consumedAt,
                               Instant createdAt) {
        this(id, tokenHash, userId, passkeyId, requestedBy, registeredAt, accountCreated, expiresAt, consumedAt,
                createdAt, null, false);
    }

    public static final Duration TTL = Duration.ofDays(7);

    /**
     * Row created with the account, before the new-account email: the token and its expiry are set
     * when the email is sent (EUD-315 decision P6, provisional).
     */
    public static OnboardingDisavowal pending(UUID userId, UUID passkeyId, String requestedBy, Instant registeredAt,
                                              boolean accountCreated) {
        return pending(userId, passkeyId, requestedBy, registeredAt, accountCreated, null, false);
    }

    /** As above, with what the ticket bound to the account, so that "it was not me" undoes exactly that. */
    @SuppressWarnings("java:S107")
    public static OnboardingDisavowal pending(UUID userId, UUID passkeyId, String requestedBy, Instant registeredAt,
                                              boolean accountCreated, UUID boundEmailId, boolean personRefBound) {
        return new OnboardingDisavowal(UUID.randomUUID(), null, userId, passkeyId, requestedBy, registeredAt,
                accountCreated, null, null, Instant.now(), boundEmailId, personRefBound, Kind.PASSKEY, null, null);
    }

    public static OnboardingDisavowal issue(String tokenHash, UUID userId, UUID passkeyId, String requestedBy,
                                            Instant registeredAt, boolean accountCreated) {
        var now = Instant.now();
        return new OnboardingDisavowal(UUID.randomUUID(), tokenHash, userId, passkeyId, requestedBy, registeredAt,
                accountCreated, registeredAt.plus(TTL), null, now, null, false, Kind.PASSKEY, null, null);
    }

    /** Row of an email added to the account, with its token: it only undoes that email. */
    public static OnboardingDisavowal forEmail(String tokenHash, UUID userId, UUID emailId, String requestedBy,
                                               Instant addedAt) {
        return new OnboardingDisavowal(UUID.randomUUID(), tokenHash, userId, null, requestedBy, addedAt, false,
                addedAt.plus(TTL), null, Instant.now(), null, false, Kind.EMAIL, emailId, null);
    }

    /** Row of a Wallet Instance registered, with its token: it only undoes that instance. */
    public static OnboardingDisavowal forDevice(String tokenHash, UUID userId, UUID instanceId, String requestedBy,
                                                Instant registeredAt) {
        return new OnboardingDisavowal(UUID.randomUUID(), tokenHash, userId, null, requestedBy, registeredAt, false,
                registeredAt.plus(TTL), null, Instant.now(), null, false, Kind.DEVICE, null, instanceId);
    }
}

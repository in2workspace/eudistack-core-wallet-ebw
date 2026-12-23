package com.eudistack.ebw.domain.model;

import java.util.UUID;

/**
 * Result of an onboarding ticket request: the onboarding URL ({@code <ebw.wallet_url>/t#<ticket>}), its lifetime
 * and the id of the pre-registration. The id is not a secret and gives no access: the requesting system uses it to
 * ask whether the ticket was opened or to withdraw it.
 */
public record OnboardingTicketIssued(String onboardingUrl, long expiresIn, UUID ticketId) {
}

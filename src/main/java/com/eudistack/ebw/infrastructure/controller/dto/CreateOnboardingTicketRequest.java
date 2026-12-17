package com.eudistack.ebw.infrastructure.controller.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Body of {@code POST /onboarding-tickets} (EUD-8 contract). {@code personRef} is optional: the opaque reference of
 * the person, sent only when the system identified them with a personal identifier (C3).
 */
public record CreateOnboardingTicketRequest(
        @NotBlank @Email @Size(max = 254) String email,
        @Size(max = 2048) String credentialOffer,
        @Min(60) Integer expiresIn,
        @Pattern(regexp = PersonRefs.PATTERN) String personRef
) {

    @Override
    public String toString() {
        return "CreateOnboardingTicketRequest[email=[redacted], credentialOffer=[redacted], expiresIn=" + expiresIn
                + ", personRef=[redacted]]";
    }
}

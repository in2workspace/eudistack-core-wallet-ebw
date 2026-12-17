package com.eudistack.ebw.infrastructure.controller.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/** Body of {@code POST /onboarding-tickets/email-check} (C3). */
public record EmailCheckRequest(
        @NotBlank @Email @Size(max = 254) String email,
        @NotBlank @Pattern(regexp = PersonRefs.PATTERN) String personRef
) {

    @Override
    public String toString() {
        return "EmailCheckRequest[email=[redacted], personRef=[redacted]]";
    }
}

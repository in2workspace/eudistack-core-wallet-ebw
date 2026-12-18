package com.eudistack.ebw.infrastructure.controller.dto;

import com.eudistack.ebw.domain.model.OnboardingDisavowal.Kind;

/** Answer of {@code POST /auth/onboarding-tickets/disavowals}: what the link undid, so the Wallet App says so. */
public record DisavowOnboardingResponse(String undone) {

    public static DisavowOnboardingResponse from(Kind kind) {
        return new DisavowOnboardingResponse(kind.name());
    }
}

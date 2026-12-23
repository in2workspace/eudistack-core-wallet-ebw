package com.eudistack.ebw.infrastructure.controller.dto;

import com.eudistack.ebw.domain.model.DisavowedChange;

/** Answer of {@code POST /auth/onboarding-tickets/disavowals}: what the link undid, so the Wallet App says so. */
public record DisavowOnboardingResponse(String undone) {

    public static DisavowOnboardingResponse from(DisavowedChange undone) {
        return new DisavowOnboardingResponse(undone.name());
    }
}

package com.eudistack.ebw.infrastructure.controller.dto;

/** Answer of {@code POST /onboarding-tickets/email-check}: {@code false} only if the email is in an account of another person. */
public record EmailCheckResponse(boolean available) {
}

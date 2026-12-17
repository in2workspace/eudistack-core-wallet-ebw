package com.eudistack.ebw.infrastructure.controller.dto;

import com.eudistack.ebw.application.workflow.AccountEmailsWorkflow.AccountEmailEntry;

import java.time.Instant;
import java.util.UUID;

/**
 * An email of the account; {@code notices} is true for the one the notices go to. {@code email} is masked when the
 * key of the session is locked and this is not the notices email.
 */
public record AccountEmailResponse(UUID id, String email, boolean notices, Instant createdAt) {

    public static AccountEmailResponse from(AccountEmailEntry entry) {
        var email = entry.email();
        return new AccountEmailResponse(email.id(), entry.shown(), entry.notices(), email.createdAt());
    }

    @Override
    public String toString() {
        return "AccountEmailResponse[id=" + id + ", email=[redacted], notices=" + notices + "]";
    }
}

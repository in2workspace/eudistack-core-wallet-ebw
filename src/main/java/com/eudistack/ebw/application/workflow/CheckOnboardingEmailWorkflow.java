package com.eudistack.ebw.application.workflow;

import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

/**
 * Tells an authorized system whether an email may be used by a person before it asks for an onboarding ticket (C3).
 * Creates nothing and traces nothing. It reveals only whether the email is in an account of another person.
 */
@Service
public class CheckOnboardingEmailWorkflow {

    private final EmailOwnership emailOwnership;

    public CheckOnboardingEmailWorkflow(EmailOwnership emailOwnership) {
        this.emailOwnership = emailOwnership;
    }

    public Mono<Boolean> isAvailable(String email, String personRef) {
        return emailOwnership.isAvailableFor(email, personRef);
    }
}

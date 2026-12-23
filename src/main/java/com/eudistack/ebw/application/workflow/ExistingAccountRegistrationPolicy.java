package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.service.OnboardingSettingsService;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * Whether the holder of an onboarding ticket may sign in or register a key in an account that already has keys:
 * the tenant turned on {@value OnboardingSettingsService#EXISTING_ACCOUNT_REGISTRATION} AND its custody is
 * passkey-bound. Without passkey custody the setting does nothing, so a tenant never gets the new path by
 * configuring one key.
 */
@Component
public class ExistingAccountRegistrationPolicy {

    private final OnboardingSettingsService onboardingSettings;
    private final PasskeyCustodyPolicy custodyPolicy;

    public ExistingAccountRegistrationPolicy(OnboardingSettingsService onboardingSettings,
                                             PasskeyCustodyPolicy custodyPolicy) {
        this.onboardingSettings = onboardingSettings;
        this.custodyPolicy = custodyPolicy;
    }

    public Mono<Boolean> isEffective() {
        return onboardingSettings.existingAccountRegistration()
                .flatMap(configured -> Boolean.TRUE.equals(configured)
                        ? custodyPolicy.isPasskeyCustody()
                        : Mono.just(false));
    }
}

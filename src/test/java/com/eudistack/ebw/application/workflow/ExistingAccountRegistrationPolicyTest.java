package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.service.OnboardingSettingsService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link ExistingAccountRegistrationPolicy}: the setting counts only with passkey custody. */
@ExtendWith(MockitoExtension.class)
class ExistingAccountRegistrationPolicyTest {

    @Mock private OnboardingSettingsService onboardingSettings;
    @Mock private PasskeyCustodyPolicy custodyPolicy;
    @InjectMocks private ExistingAccountRegistrationPolicy policy;

    @Test
    void isEffective_settingOn_andPasskeyCustody_isTrue() {
        when(onboardingSettings.existingAccountRegistration()).thenReturn(Mono.just(true));
        when(custodyPolicy.isPasskeyCustody()).thenReturn(Mono.just(true));

        StepVerifier.create(policy.isEffective()).expectNext(true).verifyComplete();
    }

    @Test
    void isEffective_settingOn_withoutPasskeyCustody_isFalse() {
        when(onboardingSettings.existingAccountRegistration()).thenReturn(Mono.just(true));
        when(custodyPolicy.isPasskeyCustody()).thenReturn(Mono.just(false));

        StepVerifier.create(policy.isEffective()).expectNext(false).verifyComplete();
    }

    @Test
    void isEffective_settingOff_isFalseWithoutAskingTheCustody() {
        when(onboardingSettings.existingAccountRegistration()).thenReturn(Mono.just(false));

        StepVerifier.create(policy.isEffective()).expectNext(false).verifyComplete();
        verify(custodyPolicy, never()).isPasskeyCustody();
    }
}

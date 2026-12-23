package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.AccountEmail;
import com.eudistack.ebw.domain.model.OnboardingPreregistration;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.repository.AccountEmailRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.service.AuditService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link PersonBinding}: what a ticket with a person reference binds to an account. */
@ExtendWith(MockitoExtension.class)
class PersonBindingTest {

    private static final String PERSON = "P0123456789";

    @Mock private WalletUserRepository userRepository;
    @Mock private AccountEmailRepository accountEmailRepository;
    @Mock private AuditService auditService;

    private PersonBinding binding;
    private WalletUser user;

    @BeforeEach
    void setUp() {
        binding = new PersonBinding(userRepository, accountEmailRepository, auditService);
        user = WalletUser.create("ana@example.com", new byte[WalletUser.USER_HANDLE_LENGTH]);
        lenient().when(userRepository.lockPersonRef(any())).thenReturn(Mono.empty());
        lenient().when(userRepository.lockEmailIgnoreCase(any())).thenReturn(Mono.empty());
        lenient().when(accountEmailRepository.ensureNoticesEmail(any(), any())).thenReturn(Mono.empty());
        lenient().when(auditService.record(any(), any(), any(), any(), any())).thenReturn(Mono.empty());
    }

    private static OnboardingPreregistration preregistration(String personRef) {
        return OnboardingPreregistration.create("h", "added@example.org", null, "portal.example.org",
                Duration.ofMinutes(5), personRef);
    }

    @Test
    void bind_ticketWithoutPersonRef_bindsNothingAndTakesNoLock() {
        StepVerifier.create(binding.bind(user, preregistration(null))).expectNext(PersonBinding.Result.NOTHING)
                .verifyComplete();

        verify(userRepository, never()).lockPersonRef(any());
    }

    @Test
    void bind_personNobodyHas_bindsItAndAddsTheEmail() {
        when(userRepository.bindPersonRef(user.getId(), PERSON)).thenReturn(Mono.just(true));
        when(userRepository.findByPersonRef(PERSON)).thenReturn(Mono.just(user));
        when(userRepository.findAllByEmailIgnoreCase("added@example.org")).thenReturn(Flux.empty());
        when(accountEmailRepository.countByUserId(user.getId())).thenReturn(Mono.just(1L));
        when(accountEmailRepository.insert(any())).thenReturn(Mono.just(true));

        StepVerifier.create(binding.bind(user, preregistration(PERSON)))
                .assertNext(result -> {
                    assertThat(result.personRefBound()).isTrue();
                    assertThat(result.addedEmail()).extracting(AccountEmail::email).isEqualTo("added@example.org");
                })
                .verifyComplete();
    }

    @Test
    void bind_personOfAnotherAccount_bindsNothingAndAddsNoEmail() {
        var other = WalletUser.create("other@example.com", new byte[WalletUser.USER_HANDLE_LENGTH]);
        when(userRepository.bindPersonRef(user.getId(), PERSON)).thenReturn(Mono.just(false));
        when(userRepository.findByPersonRef(PERSON)).thenReturn(Mono.just(other));

        StepVerifier.create(binding.bind(user, preregistration(PERSON)))
                .expectNext(new PersonBinding.Result(false, null)).verifyComplete();

        verify(accountEmailRepository, never()).insert(any());
    }

    @Test
    void bind_emailOfAnotherAccount_bindsThePersonButAddsNoEmail() {
        var other = WalletUser.create("added@example.org", new byte[WalletUser.USER_HANDLE_LENGTH]);
        when(userRepository.bindPersonRef(user.getId(), PERSON)).thenReturn(Mono.just(true));
        when(userRepository.findByPersonRef(PERSON)).thenReturn(Mono.just(user));
        when(userRepository.findAllByEmailIgnoreCase("added@example.org")).thenReturn(Flux.just(other));

        StepVerifier.create(binding.bind(user, preregistration(PERSON)))
                .expectNext(new PersonBinding.Result(true, null)).verifyComplete();

        verify(accountEmailRepository, never()).insert(any());
    }

    @Test
    void bind_accountAtTheLimitOfEmails_bindsThePersonButAddsNoEmail() {
        when(userRepository.bindPersonRef(user.getId(), PERSON)).thenReturn(Mono.just(true));
        when(userRepository.findByPersonRef(PERSON)).thenReturn(Mono.just(user));
        when(userRepository.findAllByEmailIgnoreCase("added@example.org")).thenReturn(Flux.empty());
        when(accountEmailRepository.countByUserId(user.getId()))
                .thenReturn(Mono.just((long) AccountEmail.MAX_PER_ACCOUNT));

        StepVerifier.create(binding.bind(user, preregistration(PERSON)))
                .expectNext(new PersonBinding.Result(true, null)).verifyComplete();

        verify(accountEmailRepository, never()).insert(any());
    }
}

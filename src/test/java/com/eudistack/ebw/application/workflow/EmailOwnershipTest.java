package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Flux;
import reactor.test.StepVerifier;

import java.time.Instant;
import java.util.UUID;

import static org.mockito.Mockito.when;

/** Unit tests for {@link EmailOwnership}: only an account of another person blocks an email. */
@ExtendWith(MockitoExtension.class)
class EmailOwnershipTest {

    @Mock private WalletUserRepository userRepository;
    @InjectMocks private EmailOwnership ownership;

    private static WalletUser account(String personRef) {
        return new WalletUser(UUID.randomUUID(), "a@example.com", new byte[32], Instant.now(), Instant.now(), null,
                personRef);
    }

    @Test
    void isAvailableFor_noAccount_isTrue() {
        when(userRepository.findAllByEmailIgnoreCase("a@example.com")).thenReturn(Flux.empty());

        StepVerifier.create(ownership.isAvailableFor("a@example.com", "person-1")).expectNext(true).verifyComplete();
    }

    @Test
    void isAvailableFor_accountWithoutPerson_isTrue() {
        when(userRepository.findAllByEmailIgnoreCase("a@example.com")).thenReturn(Flux.just(account(null)));

        StepVerifier.create(ownership.isAvailableFor("a@example.com", "person-1")).expectNext(true).verifyComplete();
    }

    @Test
    void isAvailableFor_accountOfTheSamePerson_isTrue() {
        when(userRepository.findAllByEmailIgnoreCase("a@example.com")).thenReturn(Flux.just(account("person-1")));

        StepVerifier.create(ownership.isAvailableFor("a@example.com", "person-1")).expectNext(true).verifyComplete();
    }

    @Test
    void isAvailableFor_accountOfAnotherPerson_isFalse() {
        when(userRepository.findAllByEmailIgnoreCase("a@example.com")).thenReturn(Flux.just(account("person-2")));

        StepVerifier.create(ownership.isAvailableFor("a@example.com", "person-1")).expectNext(false).verifyComplete();
    }
}

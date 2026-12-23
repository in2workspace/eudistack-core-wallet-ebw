package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.repository.WalletUserRepository;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.util.Objects;

/**
 * Whether an email may be used by a person. The email is not available only when it is in an account whose person
 * reference is set and is not the person's: the holder of that address is another person. An account without
 * person reference never blocks, and an email without account is free.
 */
@Component
public class EmailOwnership {

    private final WalletUserRepository userRepository;

    public EmailOwnership(WalletUserRepository userRepository) {
        this.userRepository = userRepository;
    }

    public Mono<Boolean> isAvailableFor(String email, String personRef) {
        return userRepository.findAllByEmailIgnoreCase(email)
                .filter(account -> account.getPersonRef() != null)
                .filter(account -> !Objects.equals(account.getPersonRef(), personRef))
                .hasElements()
                .map(taken -> !taken);
    }
}

package com.eudistack.ebw.infrastructure.adapter.r2dbc;

import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.infrastructure.adapter.r2dbc.mapper.UserMapper;
import com.eudistack.ebw.infrastructure.adapter.r2dbc.spring.SpringWalletUserRepository;
import com.eudistack.ebw.domain.model.exception.DuplicateAccountException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.UUID;

@Repository
public class WalletUserR2dbcRepository implements WalletUserRepository {

    private final SpringWalletUserRepository springRepository;

    public WalletUserR2dbcRepository(SpringWalletUserRepository springRepository) {
        this.springRepository = springRepository;
    }

    @Override
    public Mono<WalletUser> findById(UUID id) {
        return springRepository.findById(id).map(UserMapper::toDomain);
    }

    @Override
    public Mono<WalletUser> lockById(UUID id) {
        return springRepository.lockById(id).map(UserMapper::toDomain);
    }

    @Override
    public Mono<Void> lockEmailIgnoreCase(String email) {
        return springRepository.lockEmailIgnoreCase(email).then();
    }

    @Override
    public Mono<Void> updateLocale(UUID id, String locale) {
        return springRepository.updateLocale(id, locale).then();
    }

    @Override
    public Mono<WalletUser> findByEmail(String email) {
        return springRepository.findByEmail(email).map(UserMapper::toDomain);
    }

    @Override
    public Flux<WalletUser> findAllByEmailIgnoreCase(String email) {
        return springRepository.findAllByEmailIgnoreCase(email).map(UserMapper::toDomain);
    }

    @Override
    public Mono<WalletUser> save(WalletUser user) {
        return springRepository.existsById(user.getId())
                .flatMap(exists -> Boolean.TRUE.equals(exists)
                        ? springRepository.save(UserMapper.toEntity(user)).map(UserMapper::toDomain)
                        : springRepository.insertWithEmail(user.getId(), user.getEmail(),
                                        user.getWebauthnUserHandle(), user.getCreatedAt(), user.getUpdatedAt(),
                                        user.getLocale(), UUID.randomUUID())
                                .thenReturn(user))
                // Unique email: a concurrent verification of the same email created it first.
                .onErrorMap(DataIntegrityViolationException.class, e -> new DuplicateAccountException());
    }

    @Override
    public Mono<WalletUser> findByPersonRef(String personRef) {
        return springRepository.findByPersonRef(personRef).map(UserMapper::toDomain);
    }

    @Override
    public Mono<Void> lockPersonRef(String personRef) {
        return springRepository.lockPersonRef(personRef).then();
    }

    @Override
    public Mono<Boolean> bindPersonRef(UUID id, String personRef) {
        return springRepository.bindPersonRef(id, personRef).map(rows -> rows > 0);
    }

    @Override
    public Mono<Void> clearPersonRef(UUID id) {
        return springRepository.clearPersonRef(id).then();
    }

    @Override
    public Mono<Boolean> hasPasskeyHistory(UUID id) {
        return springRepository.hasPasskeyHistory(id);
    }

    @Override
    public Mono<Void> recordFirstPasskey(UUID id, Instant at) {
        return springRepository.recordFirstPasskey(id, at).then();
    }

    @Override
    public Mono<Boolean> changeNoticesEmail(UUID id, String email) {
        return springRepository.changeNoticesEmail(id, email).map(rows -> rows > 0);
    }
}

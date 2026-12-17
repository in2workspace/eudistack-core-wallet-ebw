package com.eudistack.ebw.infrastructure.adapter.r2dbc;

import com.eudistack.ebw.support.TestPasskeys;
import com.eudistack.ebw.infrastructure.adapter.r2dbc.entity.WalletUserEntity;
import com.eudistack.ebw.infrastructure.adapter.r2dbc.mapper.UserMapper;
import com.eudistack.ebw.infrastructure.adapter.r2dbc.spring.SpringWalletUserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link WalletUserR2dbcRepository} — lookups and insert-vs-update dispatch.
 */
class WalletUserR2dbcRepositoryTest {

    private SpringWalletUserRepository springRepository;
    private WalletUserR2dbcRepository repository;

    @BeforeEach
    void setUp() {
        springRepository = mock(SpringWalletUserRepository.class);
        repository = new WalletUserR2dbcRepository(springRepository);
    }

    @Test
    void findByIdAndFindByEmail_existingUser_mapItToTheDomain() {
        // Arrange
        var user = TestPasskeys.user("holder@example.com");
        var entity = UserMapper.toEntity(user);
        when(springRepository.findById(user.getId())).thenReturn(Mono.just(entity));
        when(springRepository.findByEmail("holder@example.com")).thenReturn(Mono.just(entity));

        // Act
        var byId = repository.findById(user.getId());
        var byEmail = repository.findByEmail("holder@example.com");

        // Assert
        StepVerifier.create(byId).assertNext(u -> assertThat(u).usingRecursiveComparison().isEqualTo(user))
                .verifyComplete();
        StepVerifier.create(byEmail).assertNext(u -> assertThat(u.getId()).isEqualTo(user.getId())).verifyComplete();
    }

    @Test
    void findAllByEmailIgnoreCase_accountsThatDifferInCase_mapsEveryOneToTheDomain() {
        // Arrange: EUD-315 P16
        var lower = TestPasskeys.user("holder@example.com");
        var upper = TestPasskeys.user("HOLDER@example.com");
        when(springRepository.findAllByEmailIgnoreCase("Holder@Example.com"))
                .thenReturn(Flux.just(UserMapper.toEntity(lower), UserMapper.toEntity(upper)));

        // Act + Assert
        StepVerifier.create(repository.findAllByEmailIgnoreCase("Holder@Example.com"))
                .assertNext(u -> assertThat(u.getId()).isEqualTo(lower.getId()))
                .assertNext(u -> assertThat(u.getId()).isEqualTo(upper.getId()))
                .verifyComplete();
    }

    @Test
    void save_newUser_insertsTheAccountAndItsEmailRowInOneStatement() {
        // Arrange
        var user = TestPasskeys.user("holder@example.com");
        when(springRepository.existsById(user.getId())).thenReturn(Mono.just(false));
        when(springRepository.insertWithEmail(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.just(1L));

        // Act
        var result = repository.save(user);

        // Assert
        StepVerifier.create(result).assertNext(saved -> assertThat(saved.getId()).isEqualTo(user.getId()))
                .verifyComplete();
        verify(springRepository).insertWithEmail(eq(user.getId()), eq("holder@example.com"), any(), any(), any(),
                any(), any());
        verify(springRepository, never()).save(any(WalletUserEntity.class));
    }

    @Test
    void save_existingUser_updatesWithoutMarkingNew() {
        // Arrange
        var user = TestPasskeys.user("holder@example.com");
        when(springRepository.existsById(user.getId())).thenReturn(Mono.just(true));
        when(springRepository.save(any(WalletUserEntity.class))).thenAnswer(inv -> Mono.just(inv.getArgument(0)));

        // Act
        var result = repository.save(user);

        // Assert
        StepVerifier.create(result).expectNextCount(1).verifyComplete();
        var saved = ArgumentCaptor.forClass(WalletUserEntity.class);
        verify(springRepository).save(saved.capture());
        assertThat(saved.getValue().isNew()).isFalse();
    }

    @Test
    void lockEmailIgnoreCase_takesTheLockAndCompletesEmpty() {
        // Arrange
        when(springRepository.lockEmailIgnoreCase("Holder@Example.com")).thenReturn(Mono.just(1));

        // Act + Assert
        StepVerifier.create(repository.lockEmailIgnoreCase("Holder@Example.com")).verifyComplete();
        verify(springRepository).lockEmailIgnoreCase("Holder@Example.com");
    }
}

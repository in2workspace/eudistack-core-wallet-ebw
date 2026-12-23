package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.OnboardingDisavowal;
import com.eudistack.ebw.domain.model.OnboardingDisavowal.Kind;
import com.eudistack.ebw.domain.model.OnboardingMode;
import com.eudistack.ebw.domain.model.OnboardingSettings;
import com.eudistack.ebw.domain.repository.OnboardingDisavowalRepository;
import com.eudistack.ebw.domain.service.OnboardingSettingsService;
import com.eudistack.ebw.domain.spi.HashProvider;
import com.eudistack.ebw.domain.spi.SecureRandomGenerator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.doReturn;

/** Unit tests for {@link DisavowalLinks}: the token of the email-added and new-device notices (D2, D3). */
@ExtendWith(MockitoExtension.class)
class DisavowalLinksTest {

    private static final String WALLET_URL = "https://cgcom.eudistack.net/wallet";
    private static final String HASH = "h".repeat(64);
    private static final Instant AT = Instant.parse("2026-12-18T09:42:00Z");
    private static final byte[] RANDOM = new byte[NotifyOnboardingAccountCreatedWorkflow.TOKEN_BYTES];

    @Mock private OnboardingDisavowalRepository disavowalRepository;
    @Mock private OnboardingSettingsService onboardingSettings;
    @Mock private HashProvider hashProvider;
    @Mock private SecureRandomGenerator randomGenerator;

    private DisavowalLinks links;
    private final UUID userId = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        links = new DisavowalLinks(disavowalRepository, onboardingSettings, hashProvider, randomGenerator);
        org.mockito.Mockito.lenient().when(randomGenerator.generateBytes(NotifyOnboardingAccountCreatedWorkflow.TOKEN_BYTES))
                .thenReturn(RANDOM);
        org.mockito.Mockito.lenient().when(hashProvider.sha256(any())).thenReturn(HASH);
        org.mockito.Mockito.lenient().when(disavowalRepository.insert(any()))
                .thenAnswer(inv -> Mono.just(inv.getArgument(0)));
    }

    private static OnboardingSettings settings(String walletUrl) {
        return new OnboardingSettings(true, Duration.ofMinutes(5), OnboardingSettings.DEFAULT_REGISTRATION_TTL,
                "security@cgcom.es", OnboardingMode.OPEN, null, walletUrl);
    }

    @Test
    void forEmail_tenantWithWalletUrl_storesAnEmailRowWithOnlyTheHashAndReturnsTheLink() {
        // Arrange
        var emailId = UUID.randomUUID();
        when(onboardingSettings.current()).thenReturn(Mono.just(settings(WALLET_URL)));

        // Act
        var link = links.forEmail(userId, emailId, AT).block();

        // Assert
        var token = Base64.getUrlEncoder().withoutPadding().encodeToString(RANDOM);
        assertThat(link).isPresent();
        assertThat(link.get().url()).isEqualTo(WALLET_URL + "/not-me#" + token);
        assertThat(link.get().expiresAt()).isEqualTo(AT.plus(OnboardingDisavowal.TTL));
        var row = ArgumentCaptor.forClass(OnboardingDisavowal.class);
        verify(disavowalRepository).insert(row.capture());
        assertThat(row.getValue().kind()).isEqualTo(Kind.EMAIL);
        assertThat(row.getValue().tokenHash()).isEqualTo(HASH);
        assertThat(row.getValue().targetEmailId()).isEqualTo(emailId);
        assertThat(row.getValue().targetWalletInstanceId()).isNull();
        assertThat(row.getValue().passkeyId()).isNull();
        assertThat(link.get().toString()).doesNotContain(token);
    }

    @Test
    void forDevice_tenantWithWalletUrl_storesADeviceRowForThatInstance() {
        // Arrange
        var instanceId = UUID.randomUUID();
        when(onboardingSettings.current()).thenReturn(Mono.just(settings(WALLET_URL)));

        // Act
        var link = links.forDevice(userId, instanceId, AT).block();

        // Assert
        assertThat(link).isPresent();
        var row = ArgumentCaptor.forClass(OnboardingDisavowal.class);
        verify(disavowalRepository).insert(row.capture());
        assertThat(row.getValue().kind()).isEqualTo(Kind.DEVICE);
        assertThat(row.getValue().targetWalletInstanceId()).isEqualTo(instanceId);
        assertThat(row.getValue().targetEmailId()).isNull();
        assertThat(row.getValue().userId()).isEqualTo(userId);
    }

    @Test
    void forEmail_tenantWithoutWalletUrl_issuesNothing() {
        // Arrange: D3, the link only exists with ebw.wallet_url
        when(onboardingSettings.current()).thenReturn(Mono.just(settings(null)));

        // Act + Assert
        StepVerifier.create(links.forEmail(userId, UUID.randomUUID(), AT))
                .expectNextMatches(java.util.Optional::isEmpty).verifyComplete();
        verify(disavowalRepository, never()).insert(any());
    }

    @Test
    void forDevice_rowCannotBeStored_givesNoLinkAndDoesNotFail() {
        // Arrange: best effort
        when(onboardingSettings.current()).thenReturn(Mono.just(settings(WALLET_URL)));
        doReturn(Mono.error(new IllegalStateException("db down")))
                .when(disavowalRepository).insert(any());

        // Act + Assert
        StepVerifier.create(links.forDevice(userId, UUID.randomUUID(), AT))
                .expectNextMatches(java.util.Optional::isEmpty).verifyComplete();
    }

    @Test
    void forEmail_settingsCannotBeRead_givesNoLinkAndDoesNotFail() {
        // Arrange
        when(onboardingSettings.current()).thenReturn(Mono.error(new IllegalStateException("config down")));

        // Act + Assert
        StepVerifier.create(links.forEmail(userId, UUID.randomUUID(), AT))
                .expectNextMatches(java.util.Optional::isEmpty).verifyComplete();
    }
}

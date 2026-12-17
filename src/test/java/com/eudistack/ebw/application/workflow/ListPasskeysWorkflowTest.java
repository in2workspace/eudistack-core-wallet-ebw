package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.WalletInstance;
import com.eudistack.ebw.domain.model.WalletInstance.DeviceType;
import com.eudistack.ebw.domain.model.WalletInstance.Status;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import com.eudistack.ebw.domain.repository.WalletInstanceRepository;
import com.eudistack.ebw.support.TestPasskeys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Flux;
import reactor.test.StepVerifier;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link ListPasskeysWorkflow}: the passkeys of the account with the one of the session, when each
 * one gets full permissions and the names of its active devices.
 */
@ExtendWith(MockitoExtension.class)
class ListPasskeysWorkflowTest {

    private static final UUID USER_ID = UUID.randomUUID();

    @Mock private UserPasskeyRepository passkeyRepository;
    @Mock private WalletInstanceRepository instanceRepository;

    private ListPasskeysWorkflow workflow;

    @BeforeEach
    void setUp() {
        workflow = new ListPasskeysWorkflow(passkeyRepository, instanceRepository);
        lenient().when(instanceRepository.findActiveByUserId(USER_ID)).thenReturn(Flux.empty());
    }

    private static WalletInstance device(String name, UUID registeredPasskeyId, String createdAt) {
        return new WalletInstance(UUID.randomUUID(), USER_ID, name, DeviceType.DESKTOP, Status.ACTIVE,
                Instant.parse(createdAt), null, null, null, registeredPasskeyId);
    }

    @Test
    void listPasskeys_accountWithPasskeys_emitsThemInOrder() {
        var laptop = TestPasskeys.create(USER_ID, "cred-1", "Laptop", "ua");
        var phone = TestPasskeys.create(USER_ID, "cred-2", "Phone", "ua");
        when(passkeyRepository.findByUserId(USER_ID)).thenReturn(Flux.just(laptop, phone));

        var result = workflow.listPasskeys(USER_ID, laptop.getId());

        StepVerifier.create(result)
                .assertNext(entries -> assertThat(entries).extracting(e -> e.passkey().getId())
                        .containsExactly(laptop.getId(), phone.getId()))
                .verifyComplete();
    }

    @Test
    void listPasskeys_userWithoutPasskeys_returnsEmpty() {
        when(passkeyRepository.findByUserId(USER_ID)).thenReturn(Flux.empty());

        var result = workflow.listPasskeys(USER_ID, UUID.randomUUID());

        StepVerifier.create(result).assertNext(entries -> assertThat(entries).isEmpty()).verifyComplete();
    }

    @Test
    void listPasskeys_passkeyOfTheSession_isTheOnlyCurrentOne() {
        var laptop = TestPasskeys.create(USER_ID, "cred-1", "Laptop", "ua");
        var phone = TestPasskeys.create(USER_ID, "cred-2", "Phone", "ua");
        when(passkeyRepository.findByUserId(USER_ID)).thenReturn(Flux.just(laptop, phone));

        var result = workflow.listPasskeys(USER_ID, phone.getId());

        StepVerifier.create(result)
                .assertNext(entries -> assertThat(entries).extracting(ListPasskeysWorkflow.PasskeyEntry::current)
                        .containsExactly(false, true))
                .verifyComplete();
    }

    @Test
    void listPasskeys_lockedPasskey_showsWhenItGetsFullPermissionsAndTheOthersShowNull() {
        var lockedUntil = Instant.now().plus(Duration.ofDays(3));
        var old = TestPasskeys.create(USER_ID, "cred-1", "Laptop", "ua");
        var added = TestPasskeys.createLockedUntil(USER_ID, "cred-2", "Phone", "ua", lockedUntil);
        when(passkeyRepository.findByUserId(USER_ID)).thenReturn(Flux.just(old, added));

        var result = workflow.listPasskeys(USER_ID, old.getId());

        StepVerifier.create(result)
                .assertNext(entries -> assertThat(entries).extracting(ListPasskeysWorkflow.PasskeyEntry::fullPermissionsAt)
                        .containsExactly(null, lockedUntil))
                .verifyComplete();
    }

    @Test
    void listPasskeys_lockThatAlreadyPassed_showsFullPermissions() {
        var added = TestPasskeys.createLockedUntil(USER_ID, "cred-2", "Phone", "ua",
                Instant.now().minus(Duration.ofSeconds(1)));
        when(passkeyRepository.findByUserId(USER_ID)).thenReturn(Flux.just(added));

        var result = workflow.listPasskeys(USER_ID, added.getId());

        StepVerifier.create(result)
                .assertNext(entries -> assertThat(entries.get(0).fullPermissionsAt()).isNull())
                .verifyComplete();
    }

    @Test
    void listPasskeys_activeDevices_areNamedUnderTheirPasskeyOldestFirst() {
        var laptop = TestPasskeys.create(USER_ID, "cred-1", "Laptop", "ua");
        var phone = TestPasskeys.create(USER_ID, "cred-2", "Phone", "ua");
        when(passkeyRepository.findByUserId(USER_ID)).thenReturn(Flux.just(laptop, phone));
        when(instanceRepository.findActiveByUserId(USER_ID)).thenReturn(Flux.just(
                device("Mac · Chrome", laptop.getId(), "2026-11-02T10:00:00Z"),
                device("iPhone · Safari", phone.getId(), "2026-11-01T10:00:00Z"),
                device("Windows · Edge", laptop.getId(), "2026-11-01T10:00:00Z")));

        var result = workflow.listPasskeys(USER_ID, laptop.getId());

        StepVerifier.create(result)
                .assertNext(entries -> {
                    assertThat(entries.get(0).deviceNames()).containsExactly("Windows · Edge", "Mac · Chrome");
                    assertThat(entries.get(1).deviceNames()).containsExactly("iPhone · Safari");
                })
                .verifyComplete();
    }

    @Test
    void listPasskeys_passkeyWithoutDevices_hasNoDeviceNames() {
        var laptop = TestPasskeys.create(USER_ID, "cred-1", "Laptop", "ua");
        when(passkeyRepository.findByUserId(USER_ID)).thenReturn(Flux.just(laptop));

        var result = workflow.listPasskeys(USER_ID, laptop.getId());

        StepVerifier.create(result)
                .assertNext(entries -> assertThat(entries.get(0).deviceNames()).isEmpty())
                .verifyComplete();
    }
}

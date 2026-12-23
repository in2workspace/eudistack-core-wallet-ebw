package com.eudistack.ebw.infrastructure.controller;

import com.eudistack.ebw.application.workflow.DeletePasskeyWorkflow;
import com.eudistack.ebw.application.workflow.ListPasskeysWorkflow;
import com.eudistack.ebw.application.workflow.ListPasskeysWorkflow.PasskeyEntry;
import com.eudistack.ebw.infrastructure.security.ActiveSessionChecker;
import com.eudistack.ebw.infrastructure.security.JwtAuthenticationToken;
import com.eudistack.ebw.support.TestPasskeys;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Unit tests for {@link PasskeyController}: the list, with the identifiers and dates the Signal API reads. */
class PasskeyControllerTest {

    @Test
    void list_passkeysOfTheAccount_mapsIdentifiersAndDates() {
        // Arrange
        var workflow = mock(ListPasskeysWorkflow.class);
        var controller = new PasskeyController(workflow, mock(DeletePasskeyWorkflow.class), mock(ActiveSessionChecker.class));
        var userId = UUID.randomUUID();
        var passkeyId = UUID.randomUUID();
        var auth = new JwtAuthenticationToken(userId, "user@example.com", UUID.randomUUID(), passkeyId,
                List.of());
        var passkey = TestPasskeys.create(userId, "cred-1", "My PC", "ua");
        var lockedUntil = java.time.Instant.parse("2026-12-24T10:00:00Z");
        when(workflow.listPasskeys(userId, passkeyId)).thenReturn(Mono.just(List.of(
                new PasskeyEntry(passkey, true, lockedUntil, List.of("Mac · Chrome")))));

        // Act
        var result = controller.list(auth);

        // Assert
        StepVerifier.create(result)
                .assertNext(list -> {
                    assertThat(list).hasSize(1);
                    assertThat(list.get(0).id()).isEqualTo(passkey.getId());
                    assertThat(list.get(0).credentialId()).isEqualTo("cred-1");
                    assertThat(list.get(0).createdAt()).isEqualTo(passkey.getCreatedAt());
                    assertThat(list.get(0).lastUsedAt()).isEqualTo(passkey.getLastUsedAt());
                    assertThat(list.get(0).current()).isTrue();
                    assertThat(list.get(0).fullPermissionsAt()).isEqualTo(lockedUntil);
                    assertThat(list.get(0).deviceNames()).containsExactly("Mac · Chrome");
                })
                .verifyComplete();
    }
}

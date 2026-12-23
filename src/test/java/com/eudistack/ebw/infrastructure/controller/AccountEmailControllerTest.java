package com.eudistack.ebw.infrastructure.controller;

import com.eudistack.ebw.application.workflow.AccountEmailsWorkflow;
import com.eudistack.ebw.application.workflow.AccountEmailsWorkflow.AccountEmailEntry;
import com.eudistack.ebw.application.workflow.AccountEmailsWorkflow.Added;
import com.eudistack.ebw.application.workflow.WalletSession;
import com.eudistack.ebw.domain.model.AccountEmail;
import com.eudistack.ebw.infrastructure.controller.dto.AddEmailRequest;
import com.eudistack.ebw.infrastructure.controller.dto.RequestEmailCodeRequest;
import com.eudistack.ebw.infrastructure.security.JwtAuthenticationToken;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link AccountEmailController}: the session it passes on and how it maps the answers. */
class AccountEmailControllerTest {

    private final UUID userId = UUID.randomUUID();
    private final UUID sessionId = UUID.randomUUID();
    private final UUID passkeyId = UUID.randomUUID();
    private final UUID instanceId = UUID.randomUUID();

    private AccountEmailsWorkflow workflow;
    private AccountEmailController controller;
    private JwtAuthenticationToken auth;
    private WalletSession session;

    @BeforeEach
    void setUp() {
        workflow = mock(AccountEmailsWorkflow.class);
        controller = new AccountEmailController(workflow);
        auth = new JwtAuthenticationToken(userId, "ana@example.com", sessionId, passkeyId, instanceId, List.of());
        session = new WalletSession(userId, sessionId, passkeyId, instanceId);
    }

    @Test
    void list_emailsOfTheAccount_mapsWhatTheKeyMaySee() {
        var notices = AccountEmail.create(userId, "ana@example.com");
        var masked = AccountEmail.create(userId, "second@example.org");
        when(workflow.list(session)).thenReturn(Mono.just(List.of(
                new AccountEmailEntry(notices, true, false), new AccountEmailEntry(masked, false, true))));

        StepVerifier.create(controller.list(auth))
                .assertNext(list -> {
                    assertThat(list).hasSize(2);
                    assertThat(list.get(0).id()).isEqualTo(notices.id());
                    assertThat(list.get(0).email()).isEqualTo("ana@example.com");
                    assertThat(list.get(0).notices()).isTrue();
                    assertThat(list.get(0).createdAt()).isEqualTo(notices.createdAt());
                    assertThat(list.get(1).email()).isEqualTo("s***@example.org");
                    assertThat(list.get(1).notices()).isFalse();
                })
                .verifyComplete();
    }

    @Test
    void requestCode_email_passesTheSessionOn() {
        when(workflow.requestCode(session, "new@example.net")).thenReturn(Mono.empty());

        StepVerifier.create(controller.requestCode(new RequestEmailCodeRequest("new@example.net"), auth))
                .verifyComplete();
        verify(workflow).requestCode(session, "new@example.net");
    }

    @Test
    void add_newEmail_answers201WithIt() {
        var added = AccountEmail.create(userId, "new@example.net");
        when(workflow.add(session, "new@example.net", "123456"))
                .thenReturn(Mono.just(new Added(new AccountEmailEntry(added, false), true)));

        StepVerifier.create(controller.add(new AddEmailRequest("new@example.net", "123456"), auth))
                .assertNext(response -> {
                    assertThat(response.getStatusCode().value()).isEqualTo(201);
                    assertThat(response.getBody().id()).isEqualTo(added.id());
                })
                .verifyComplete();
    }

    @Test
    void add_emailTheAccountAlreadyHad_answers200WithTheSameItem() {
        var existing = AccountEmail.create(userId, "new@example.net");
        when(workflow.add(session, "new@example.net", "123456"))
                .thenReturn(Mono.just(new Added(new AccountEmailEntry(existing, false), false)));

        StepVerifier.create(controller.add(new AddEmailRequest("new@example.net", "123456"), auth))
                .assertNext(response -> {
                    assertThat(response.getStatusCode().value()).isEqualTo(200);
                    assertThat(response.getBody().id()).isEqualTo(existing.id());
                })
                .verifyComplete();
    }

    @Test
    void changeNoticesAndRemove_email_passTheSessionOn() {
        var id = UUID.randomUUID();
        when(workflow.changeNotices(session, id)).thenReturn(Mono.empty());
        when(workflow.remove(session, id)).thenReturn(Mono.empty());

        StepVerifier.create(controller.changeNotices(id, auth)).verifyComplete();
        StepVerifier.create(controller.remove(id, auth)).verifyComplete();
        verify(workflow).changeNotices(session, id);
        verify(workflow).remove(session, id);
    }
}

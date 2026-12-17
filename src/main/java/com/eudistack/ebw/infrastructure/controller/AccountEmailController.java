package com.eudistack.ebw.infrastructure.controller;

import com.eudistack.ebw.application.workflow.AccountEmailsWorkflow;
import com.eudistack.ebw.application.workflow.WalletSession;
import com.eudistack.ebw.infrastructure.controller.dto.AccountEmailResponse;
import com.eudistack.ebw.infrastructure.controller.dto.AddEmailRequest;
import com.eudistack.ebw.infrastructure.controller.dto.RequestEmailCodeRequest;
import com.eudistack.ebw.infrastructure.security.JwtAuthenticationToken;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.UUID;

/**
 * The emails of the account of the session (C4). Authenticated with the session access token like the passkey
 * routes: a bearer token, which a cross-site form cannot send, so no extra header is needed. Every write fails
 * with {@code 403 passkey_locked} while the passkey of the session is locked.
 */
@RestController
@RequestMapping("/api/v1/account/emails")
@Validated
public class AccountEmailController {

    private final AccountEmailsWorkflow workflow;

    public AccountEmailController(AccountEmailsWorkflow workflow) {
        this.workflow = workflow;
    }

    @GetMapping
    public Mono<List<AccountEmailResponse>> list(JwtAuthenticationToken auth) {
        return workflow.list(sessionOf(auth))
                .map(entries -> entries.stream().map(AccountEmailResponse::from).toList());
    }

    /** The same answer whether or not the email is taken. */
    @PostMapping("/code")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public Mono<Void> requestCode(@Valid @RequestBody RequestEmailCodeRequest request, JwtAuthenticationToken auth) {
        return workflow.requestCode(sessionOf(auth), request.email());
    }

    /** 201 with the new email; 200 with the same item if the account already had it. */
    @PostMapping
    public Mono<ResponseEntity<AccountEmailResponse>> add(@Valid @RequestBody AddEmailRequest request,
                                                          JwtAuthenticationToken auth) {
        return workflow.add(sessionOf(auth), request.email(), request.code())
                .map(added -> ResponseEntity.status(added.created() ? HttpStatus.CREATED : HttpStatus.OK)
                        .body(AccountEmailResponse.from(added.entry())));
    }

    @PutMapping("/{id}/notices")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> changeNotices(@PathVariable UUID id, JwtAuthenticationToken auth) {
        return workflow.changeNotices(sessionOf(auth), id);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> remove(@PathVariable UUID id, JwtAuthenticationToken auth) {
        return workflow.remove(sessionOf(auth), id);
    }

    private static WalletSession sessionOf(JwtAuthenticationToken auth) {
        return new WalletSession(auth.getUserId(), auth.getSessionId(), auth.getPasskeyId(),
                auth.getWalletInstanceId());
    }
}

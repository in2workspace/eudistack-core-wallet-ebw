package com.eudistack.ebw.infrastructure.controller;

import com.eudistack.ebw.application.workflow.DeletePasskeyWorkflow;
import com.eudistack.ebw.application.workflow.ListPasskeysWorkflow;
import com.eudistack.ebw.application.workflow.WalletSession;
import com.eudistack.ebw.infrastructure.controller.dto.PasskeyResponse;
import com.eudistack.ebw.infrastructure.security.ActiveSessionChecker;
import com.eudistack.ebw.infrastructure.security.JwtAuthenticationToken;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.UUID;

/**
 * The passkeys of the account: the list, read by the Wallet App for the Signal API (EUD-8 FR-17) and to show the
 * passkeys of the account, and the removal of one. The API of passkeys does not manage devices (EUD-15 AD-4):
 * there is no route to rename a passkey. Devices are the Wallet Instances ({@link WalletInstanceController});
 * registering a passkey is {@link PasskeyRegistrationController}. After a removal, the cached state of the
 * sessions it ended is forgotten here, so the next request sees them ended.
 */
@RestController
@RequestMapping("/api/v1/auth/passkeys")
public class PasskeyController {

    private final ListPasskeysWorkflow listPasskeysWorkflow;
    private final DeletePasskeyWorkflow deletePasskeyWorkflow;
    private final ActiveSessionChecker activeSessionChecker;

    public PasskeyController(ListPasskeysWorkflow listPasskeysWorkflow, DeletePasskeyWorkflow deletePasskeyWorkflow,
                             ActiveSessionChecker activeSessionChecker) {
        this.listPasskeysWorkflow = listPasskeysWorkflow;
        this.deletePasskeyWorkflow = deletePasskeyWorkflow;
        this.activeSessionChecker = activeSessionChecker;
    }

    @GetMapping
    public Mono<List<PasskeyResponse>> list(JwtAuthenticationToken auth) {
        return listPasskeysWorkflow.listPasskeys(auth.getUserId(), auth.getPasskeyId())
                .map(entries -> entries.stream().map(PasskeyResponse::from).toList());
    }

    @DeleteMapping("/{id}")
    public Mono<ResponseEntity<Void>> delete(@PathVariable UUID id, JwtAuthenticationToken auth) {
        var session = new WalletSession(auth.getUserId(), auth.getSessionId(), auth.getPasskeyId(),
                auth.getWalletInstanceId());
        return deletePasskeyWorkflow.delete(session, id)
                .flatMapMany(Flux::fromIterable)
                .concatMap(activeSessionChecker::forget)
                .then(Mono.just(ResponseEntity.noContent().<Void>build()));
    }
}

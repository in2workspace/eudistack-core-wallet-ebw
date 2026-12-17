package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.WalletInstance.RevokedBy;
import com.eudistack.ebw.domain.model.exception.InvalidSessionException;
import com.eudistack.ebw.domain.model.exception.LastPasskeyException;
import com.eudistack.ebw.domain.model.exception.PasskeyNotFoundException;
import com.eudistack.ebw.domain.repository.RefreshTokenRepository;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.spi.TransactionRunner;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * The holder removes a passkey of their account. In one transaction: the Wallet Instances registered with it are
 * revoked (as "it was not me" does), its sessions end, it is deleted and the action is traced. Emits the sessions
 * that ended, so the caller forgets their cached state on this service instance at once.
 *
 * <p>The account row is locked first, so two removals at once never leave the account without a passkey. A passkey
 * of another account is not found. The last passkey is never removed. A locked passkey ({@link PasskeyLock}) can
 * only remove itself.
 *
 * <p>What hangs from the passkey stays consistent: its sessions go with it, the attestations obtained with it and
 * its PRF salts lose their passkey (hidden with passkey custody and purged once expired, see
 * {@link PurgeOrphanCredentialsWorkflow}), and its "it was not me" row stays without passkey.
 */
@Service
public class DeletePasskeyWorkflow {

    private final UserPasskeyRepository passkeyRepository;
    private final WalletUserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final WalletInstanceRevoker instanceRevoker;
    private final PasskeyLock passkeyLock;
    private final AuditService auditService;
    private final TransactionRunner transactionRunner;

    @SuppressWarnings("java:S107")
    public DeletePasskeyWorkflow(UserPasskeyRepository passkeyRepository, WalletUserRepository userRepository,
                                 RefreshTokenRepository refreshTokenRepository, WalletInstanceRevoker instanceRevoker,
                                 PasskeyLock passkeyLock, AuditService auditService,
                                 TransactionRunner transactionRunner) {
        this.passkeyRepository = passkeyRepository;
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.instanceRevoker = instanceRevoker;
        this.passkeyLock = passkeyLock;
        this.auditService = auditService;
        this.transactionRunner = transactionRunner;
    }

    /**
     * @throws PasskeyNotFoundException (signal) unknown, or of another account
     * @throws com.eudistack.ebw.domain.model.exception.PasskeyLockedException (signal) the passkey of the session is
     *         locked and the one to remove is another
     * @throws LastPasskeyException (signal) it is the last passkey of the account
     * @throws InvalidSessionException (signal) the account or the passkey of the session is gone
     */
    public Mono<List<UUID>> delete(WalletSession session, UUID passkeyId) {
        return transactionRunner.inTransaction(userRepository.lockById(session.userId())
                .switchIfEmpty(Mono.error(new InvalidSessionException()))
                .then(passkeyRepository.findByIdAndUserId(passkeyId, session.userId()))
                .switchIfEmpty(Mono.error(new PasskeyNotFoundException()))
                .flatMap(passkey -> requirePermission(session, passkeyId)
                        .then(passkeyRepository.countByUserId(session.userId()).defaultIfEmpty(0L))
                        .flatMap(count -> count <= 1
                                ? Mono.<List<UUID>>error(new LastPasskeyException())
                                : remove(session, passkeyId))));
    }

    /** A locked passkey can only remove itself. */
    private Mono<Void> requirePermission(WalletSession session, UUID passkeyId) {
        return Objects.equals(passkeyId, session.passkeyId())
                ? Mono.empty()
                : passkeyLock.requireFullPermissions(session);
    }

    private Mono<List<UUID>> remove(WalletSession session, UUID passkeyId) {
        // Each list is read whole before the next statement: they share the connection of the transaction.
        return instanceRevoker.revokeRegisteredWith(passkeyId, session.userId(), RevokedBy.HOLDER).collectList()
                .flatMap(deviceSessions -> refreshTokenRepository.revokeByPasskeyId(passkeyId).collectList()
                        .map(passkeySessions -> distinct(deviceSessions, passkeySessions)))
                .flatMap(sessions -> passkeyRepository.deleteById(passkeyId)
                        .then(auditService.record(AuthAuditEvents.ENTITY_PASSKEY, passkeyId,
                                AuthAuditEvents.PASSKEY_DELETED, session.userId(),
                                Map.of("current", Objects.equals(passkeyId, session.passkeyId()))))
                        .thenReturn(sessions));
    }

    private static List<UUID> distinct(List<UUID> first, List<UUID> second) {
        var sessions = new LinkedHashSet<UUID>(first);
        sessions.addAll(second);
        return List.copyOf(sessions);
    }
}

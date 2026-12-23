package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.UserPasskey;
import com.eudistack.ebw.domain.model.WalletInstance;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import com.eudistack.ebw.domain.repository.WalletInstanceRepository;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * The passkeys of the account: for the Signal API of the Wallet App (EUD-15 AD-4), and for the holder to manage
 * them: which one is the key of this session, when each one gets full permissions, and the names of the active
 * devices registered with it (empty for the other keys while the key of the session is locked).
 */
@Service
public class ListPasskeysWorkflow {

    private final UserPasskeyRepository passkeyRepository;
    private final WalletInstanceRepository instanceRepository;

    /**
     * A passkey of the account as the holder sees it.
     *
     * @param current          the passkey of the session that asks
     * @param fullPermissionsAt when the passkey stops being locked; {@code null} when it has them now
     * @param deviceNames      names of the active devices registered with it, the oldest first
     */
    public record PasskeyEntry(UserPasskey passkey, boolean current, Instant fullPermissionsAt,
                               List<String> deviceNames) {}

    public ListPasskeysWorkflow(UserPasskeyRepository passkeyRepository,
                                WalletInstanceRepository instanceRepository) {
        this.passkeyRepository = passkeyRepository;
        this.instanceRepository = instanceRepository;
    }

    public Mono<List<PasskeyEntry>> listPasskeys(UUID userId, UUID currentPasskeyId) {
        return Mono.zip(passkeyRepository.findByUserId(userId).collectList(),
                        instanceRepository.findActiveByUserId(userId).collectList())
                .map(tuple -> entries(tuple.getT1(), tuple.getT2(), currentPasskeyId, Instant.now()));
    }

    private static List<PasskeyEntry> entries(List<UserPasskey> passkeys, List<WalletInstance> devices,
                                              UUID currentPasskeyId, Instant now) {
        var namesByPasskey = devices.stream()
                .sorted(Comparator.comparing(WalletInstance::createdAt))
                .collect(Collectors.groupingBy(WalletInstance::registeredPasskeyId,
                        Collectors.mapping(WalletInstance::displayName, Collectors.toList())));
        // A key added less than 7 days ago sees no device names of the other keys: whoever holds it learns nothing
        // about the devices of the holder.
        boolean currentLocked = passkeys.stream()
                .anyMatch(passkey -> passkey.getId().equals(currentPasskeyId) && passkey.isLockedAt(now));
        return passkeys.stream()
                .map(passkey -> new PasskeyEntry(passkey, passkey.getId().equals(currentPasskeyId),
                        passkey.isLockedAt(now) ? passkey.getLockedUntil() : null,
                        currentLocked && !passkey.getId().equals(currentPasskeyId)
                                ? List.of()
                                : namesByPasskey.getOrDefault(passkey.getId(), List.of())))
                .toList();
    }
}

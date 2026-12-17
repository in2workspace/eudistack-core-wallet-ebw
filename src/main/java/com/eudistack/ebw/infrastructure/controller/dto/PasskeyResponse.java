package com.eudistack.ebw.infrastructure.controller.dto;

import com.eudistack.ebw.application.workflow.ListPasskeysWorkflow.PasskeyEntry;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * A passkey of the account: its identifiers and dates (the Signal API of the Wallet App reads them), whether it is
 * the passkey of this session, when it gets full permissions ({@code null} when it has them) and the names of the
 * active devices registered with it. The name and the type of a device belong to its Wallet Instance (EUD-15).
 */
public record PasskeyResponse(UUID id, String credentialId, Instant createdAt, Instant lastUsedAt, boolean current,
                              Instant fullPermissionsAt, List<String> deviceNames) {

    public static PasskeyResponse from(PasskeyEntry entry) {
        var passkey = entry.passkey();
        return new PasskeyResponse(passkey.getId(), passkey.getCredentialId(), passkey.getCreatedAt(),
                passkey.getLastUsedAt(), entry.current(), entry.fullPermissionsAt(), entry.deviceNames());
    }
}

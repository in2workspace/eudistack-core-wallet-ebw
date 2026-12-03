package com.eudistack.ebw.infrastructure.controller.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Body of {@code PATCH /wallet-instances/{id}} (EUD-15 {@code RenameWalletInstanceRequest}): bounded as in
 * {@link RegisterWalletInstanceRequest}, trimmed and checked against the rule of 50 by the service.
 */
public record RenameWalletInstanceRequest(
        @NotBlank @Size(max = WalletInstanceRequestLimits.DISPLAY_NAME_MAX_INPUT) String displayName) {
}

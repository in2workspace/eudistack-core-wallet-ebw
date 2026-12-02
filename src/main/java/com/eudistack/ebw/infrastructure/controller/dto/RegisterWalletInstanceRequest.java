package com.eudistack.ebw.infrastructure.controller.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Body of {@code POST /wallet-instances} (EUD-15 {@code RegisterWalletInstanceRequest}); {@code deviceType} is
 * {@code mobile}, {@code tablet} or {@code desktop}.
 *
 * <p>{@link Size} bounds the input (SEC-11) and counts UTF-16 units, while the contract's 50 characters are code
 * points: the bound is loose on purpose, and the workflow trims the name and applies the rule of 50
 * ({@code WalletInstance.normalizeDisplayName}).
 */
public record RegisterWalletInstanceRequest(
        @NotBlank @Size(max = WalletInstanceRequestLimits.DISPLAY_NAME_MAX_INPUT) String displayName,
        @NotNull @Pattern(regexp = WalletInstanceRequestLimits.DEVICE_TYPES) String deviceType) {
}

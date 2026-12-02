package com.eudistack.ebw.infrastructure.controller.dto;

/** Input bounds of the Wallet Instances request bodies (SEC-11). */
final class WalletInstanceRequestLimits {

    /**
     * Loose bound of the device name in UTF-16 units: 50 code points take at most 100 units, plus the spaces the
     * service trims. The rule of 50 characters stays in the domain.
     */
    static final int DISPLAY_NAME_MAX_INPUT = 200;

    /** The {@code DeviceType} values of the contract. */
    static final String DEVICE_TYPES = "mobile|tablet|desktop";

    private WalletInstanceRequestLimits() {
    }
}

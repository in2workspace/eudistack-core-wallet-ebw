package com.eudistack.ebw.domain.model;

import java.time.Instant;

/**
 * Content of the new-device email (EUD-15 wireframes "Dispositivo nuevo", FR-08): any other device registered
 * in an account that already existed.
 *
 * @param registeredAt when the device was registered
 * @param deviceName   name the device was registered with
 * @param passkeyAdded a passkey was added in the same session to an account that already had one: the email
 *                     says so and replaces the new-passkey email (EUD-8 FR-10)
 * @param devicesUrl   "Dispositivos" of the Wallet App, {@code null} if the tenant has no {@code ebw.wallet_url}
 * @param disavowalUrl single-use "it was not me" link that revokes only this device, {@code null} without
 *                     {@code ebw.wallet_url}
 * @param linkExpiresAt when the link stops working, {@code null} without a link
 */
public record NewDeviceNotice(Instant registeredAt, String deviceName, boolean passkeyAdded, String devicesUrl,
                              String disavowalUrl, Instant linkExpiresAt) {

    public NewDeviceNotice(Instant registeredAt, String deviceName, boolean passkeyAdded, String devicesUrl) {
        this(registeredAt, deviceName, passkeyAdded, devicesUrl, null, null);
    }

    /** Never prints the link: it carries the single-use token. */
    @Override
    public String toString() {
        return "NewDeviceNotice[registeredAt=" + registeredAt + ", deviceName=" + deviceName + ", passkeyAdded="
                + passkeyAdded + ", devicesUrl=" + devicesUrl + ", disavowalUrl=[redacted], linkExpiresAt="
                + linkExpiresAt + "]";
    }
}

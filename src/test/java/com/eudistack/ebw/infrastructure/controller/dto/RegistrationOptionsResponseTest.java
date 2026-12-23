package com.eudistack.ebw.infrastructure.controller.dto;

import com.eudistack.ebw.domain.model.RegistrationOptions;
import com.eudistack.ebw.domain.model.RelyingPartySettings;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** Unit tests for {@link RegistrationOptionsResponse#from}: WebAuthn creation options mapping. */
class RegistrationOptionsResponseTest {

    private static final UUID CEREMONY_ID = UUID.fromString("0b0d3c1e-6a53-4b53-9a0e-1f1b3d6f2a11");
    private static final byte[] USER_HANDLE = {(byte) 0xfb, (byte) 0xff, 1};
    private static final byte[] CHALLENGE = {(byte) 0xff, (byte) 0xfe, 2, 3};

    private static RegistrationOptions options(boolean requestPrf) {
        return new RegistrationOptions(CEREMONY_ID,
                new RelyingPartySettings("wallet.example", "Wallet", List.of("https://wallet.example")),
                USER_HANDLE, "ana@example.com", CHALLENGE, List.of(), requestPrf);
    }

    @Test
    void from_prfRequested_mapsOptionsWithBase64UrlAndPrfExtension() {
        // Act
        var response = RegistrationOptionsResponse.from(options(true), List.of(-7L, -257L));

        // Assert
        var urlNoPadding = Base64.getUrlEncoder().withoutPadding();
        var publicKey = response.publicKey();
        assertThat(response.ceremonyId()).isEqualTo(CEREMONY_ID);
        assertThat(publicKey.rp()).isEqualTo(new RegistrationOptionsResponse.RelyingParty("wallet.example", "Wallet"));
        assertThat(publicKey.user()).isEqualTo(new RegistrationOptionsResponse.User(
                urlNoPadding.encodeToString(USER_HANDLE), "ana@example.com", "ana@example.com"));
        assertThat(publicKey.challenge()).isEqualTo(urlNoPadding.encodeToString(CHALLENGE)).doesNotContain("=");
        assertThat(publicKey.pubKeyCredParams()).containsExactly(
                new RegistrationOptionsResponse.CredentialParameter("public-key", -7),
                new RegistrationOptionsResponse.CredentialParameter("public-key", -257));
        assertThat(publicKey.timeout()).isEqualTo(RegistrationOptionsResponse.TIMEOUT_MILLIS);
        assertThat(publicKey.excludeCredentials()).isEmpty();
        assertThat(publicKey.hints()).containsExactly("client-device", "hybrid", "security-key");
        assertThat(publicKey.authenticatorSelection())
                .isEqualTo(new RegistrationOptionsResponse.AuthenticatorSelection("required", "required"));
        assertThat(publicKey.attestation()).isEqualTo("none");
        assertThat(publicKey.extensions()).isEqualTo(Map.of("prf", Map.of()));
    }

    @Test
    void from_prfNotRequested_leavesExtensionsOut() {
        // Act
        var response = RegistrationOptionsResponse.from(options(false), List.of(-7L));

        // Assert
        assertThat(response.publicKey().extensions()).isNull();
    }
}

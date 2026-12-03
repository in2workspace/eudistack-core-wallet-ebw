package com.eudistack.ebw.infrastructure.adapter.email;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Properties;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The email bundles of the three languages (EUD-8 AD-10) have the same keys: the base bundle is empty on purpose,
 * so a key added only to one language would reach the others unresolved without failing anything else.
 */
class EmailMessageBundlesTest {

    @Test
    void catalanAndEnglish_haveExactlyTheKeysOfSpanish() throws IOException {
        Set<String> spanish = keysOf("messages_es.properties");

        assertThat(spanish).isNotEmpty();
        assertThat(keysOf("messages_ca.properties")).containsExactlyInAnyOrderElementsOf(spanish);
        assertThat(keysOf("messages_en.properties")).containsExactlyInAnyOrderElementsOf(spanish);
    }

    @Test
    void baseBundle_staysEmpty() throws IOException {
        assertThat(keysOf("messages.properties")).isEmpty();
    }

    private static Set<String> keysOf(String bundle) throws IOException {
        var resource = EmailMessageBundlesTest.class.getClassLoader().getResourceAsStream(bundle);
        assertThat(resource).as(bundle).isNotNull();
        var properties = new Properties();
        try (var reader = new InputStreamReader(resource, StandardCharsets.UTF_8)) {
            properties.load(reader);
        }
        return properties.stringPropertyNames();
    }
}

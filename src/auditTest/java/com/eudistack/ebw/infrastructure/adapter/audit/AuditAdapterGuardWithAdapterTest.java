package com.eudistack.ebw.infrastructure.adapter.audit;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The start-up guard of DT-002 AD-12 in the full build, where the audit adapter is on the classpath: the publisher
 * can be turned on.
 */
class AuditAdapterGuardWithAdapterTest {

    @Test
    void publisherEnabled_withTheAdapter_doesNotStopTheStartUp() {
        new ApplicationContextRunner().withUserConfiguration(AuditAdapterGuard.class)
                .withPropertyValues("auditoria.publisher.enabled=true")
                .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(AuditAdapterGuard.class));
    }
}

package com.eudistack.ebw.infrastructure.adapter.audit;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The start-up guard of DT-002 AD-12 on the public classpath of these tests, where the audit adapter is absent
 * (it lives in src/audit): with the publisher on, the context does not start and says why.
 */
class AuditAdapterGuardTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(AuditAdapterGuard.class);

    @Test
    void publisherEnabled_withoutTheAdapter_stopsTheStartUpNamingTheMissingAdapter() {
        contextRunner.withPropertyValues("auditoria.publisher.enabled=true")
                .run(context -> assertThat(context).hasFailed()
                        .getFailure()
                        // thrown by the post-processor itself, before any bean exists: no wrapping exception
                        .isInstanceOf(IllegalStateException.class)
                        .hasMessageContaining("auditoria.publisher.enabled is true")
                        .hasMessageContaining("no audit adapter (StarterAuditTrailAdapter)"));
    }

    @Test
    void publisherDisabled_doesNotStopTheStartUp() {
        contextRunner.withPropertyValues("auditoria.publisher.enabled=false")
                .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(AuditAdapterGuard.class));
    }

    @Test
    void publisherNotSet_doesNotStopTheStartUp() {
        contextRunner.run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(AuditAdapterGuard.class));
    }
}

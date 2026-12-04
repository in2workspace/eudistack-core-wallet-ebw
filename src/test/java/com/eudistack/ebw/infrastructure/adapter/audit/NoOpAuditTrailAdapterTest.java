package com.eudistack.ebw.infrastructure.adapter.audit;

import com.eudistack.ebw.domain.model.audit.AuditEntry;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import reactor.test.StepVerifier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

/** The no-op audit trail and the two signals of DT-002 AD-12: the WARN when it is created and auditoria.required. */
class NoOpAuditTrailAdapterTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(NoOpAuditTrailAdapter.class);

    @Test
    void auditNotRequired_theNoOpStartsAndRecordsNothing() {
        contextRunner.run(context -> {
            assertThat(context).hasNotFailed().hasSingleBean(NoOpAuditTrailAdapter.class);
            StepVerifier.create(context.getBean(NoOpAuditTrailAdapter.class)
                    .stageInNewTransaction(mock(AuditEntry.class))).verifyComplete();
        });
    }

    @Test
    void auditRequired_theNoOpStopsTheStartUp() {
        // AUDIT_REQUIRED=true on an image without audit, or with the publisher off
        contextRunner.withPropertyValues("auditoria.required=true")
                .run(context -> assertThat(context).hasFailed()
                        .getFailure()
                        .rootCause()
                        .isInstanceOf(IllegalStateException.class)
                        .hasMessageContaining("auditoria.required is true")
                        .hasMessageContaining("no-op"));
    }

    @Test
    void auditRequired_constructedDirectly_throws() {
        assertThatThrownBy(() -> new NoOpAuditTrailAdapter(true))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("AUDIT_REQUIRED");
    }

    @Test
    void publisherEnabled_theNoOpIsNotCreated() {
        contextRunner.withPropertyValues("auditoria.publisher.enabled=true", "auditoria.required=true")
                .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(NoOpAuditTrailAdapter.class));
    }
}

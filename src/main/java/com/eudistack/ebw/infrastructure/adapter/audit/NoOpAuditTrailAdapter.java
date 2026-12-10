package com.eudistack.ebw.infrastructure.adapter.audit;

import com.eudistack.ebw.domain.model.audit.AuditEntry;
import com.eudistack.ebw.domain.spi.AuditTrailPort;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * The audit trail while the publisher is off: it records nothing, so the use cases behave the same with
 * auditing on or off.
 *
 * <p>It never stays silent (DT-002 AD-12): it logs a WARN when it is created, and with {@code auditoria.required}
 * ({@code AUDIT_REQUIRED}) the service does not start, so an environment that must audit cannot run without it.
 */
@Slf4j
@Component
@ConditionalOnBooleanProperty(name = "auditoria.publisher.enabled", havingValue = false, matchIfMissing = true)
public class NoOpAuditTrailAdapter implements AuditTrailPort {

    public NoOpAuditTrailAdapter(@Value("${auditoria.required:false}") boolean required) {
        if (required) {
            throw new IllegalStateException("auditoria.required is true (AUDIT_REQUIRED) but the audit trail is the "
                    + "no-op: set auditoria.publisher.enabled (AUDIT_PUBLISHER_ENABLED) on an image built with the "
                    + "audit starter (-PenableAudit=true)");
        }
        log.warn("Audit trail disabled: no audit event is recorded (auditoria.publisher.enabled is false, or this "
                + "build has no audit starter)");
    }

    @Override
    public Mono<Void> stageInNewTransaction(AuditEntry entry) {
        return Mono.empty();
    }
}

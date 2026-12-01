package com.eudistack.ebw.infrastructure.adapter.audit;

import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingClass;
import org.springframework.stereotype.Component;

/**
 * Stops the start-up when {@code auditoria.publisher.enabled} is on and this build has no audit adapter
 * (DT-002 AD-12): a public build, compiled without the private audit starter, would otherwise fail later with a
 * missing {@code AuditTrailPort} bean, or not at all if one is added. The class is named as a string, so this guard
 * compiles without the starter.
 *
 * <p>A bean factory post-processor runs before any other bean is created, so this message is the first error.
 */
@Component
@ConditionalOnBooleanProperty("auditoria.publisher.enabled")
@ConditionalOnMissingClass("com.eudistack.ebw.infrastructure.adapter.audit.StarterAuditTrailAdapter")
public class AuditAdapterGuard implements BeanFactoryPostProcessor {

    @Override
    public void postProcessBeanFactory(ConfigurableListableBeanFactory beanFactory) {
        throw new IllegalStateException("auditoria.publisher.enabled is true (AUDIT_PUBLISHER_ENABLED) but this "
                + "build has no audit adapter (StarterAuditTrailAdapter): it was compiled without the audit starter. "
                + "Build it with -PenableAudit=true, or turn the publisher off");
    }
}

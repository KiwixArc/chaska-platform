package org.com.platform.chaska.audittrail.interfaces.rest.annotations;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Declarative annotation to automatically audit controller or service invocations
 * (e.g., document views, downloads, transitions) without boilerplate.
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface AuditedAction {

    /**
     * Unique audit event type code (e.g., "DOC_VIEWED", "DOC_DOWNLOADED").
     */
    String eventCode();

    /**
     * Target resource type classification.
     */
    ResourceType resourceType() default ResourceType.DOCUMENT;

    /**
     * Human-readable description of the action.
     */
    String action() default "";
}


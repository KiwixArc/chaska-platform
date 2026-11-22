package org.com.platform.chaska.audittrail.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;

import java.util.Objects;

/**
 * Dynamic classification and metadata for auditable platform actions.
 * Replaces hardcoded Enums to allow runtime registration of new event types,
 * categories (Authentication, Document Management, Privacy, Administration),
 * severity levels, and automated alert triggering.
 */
@Entity
@Table(name = "audit_event_types")
@Getter
@ToString
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class AuditEventType {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "event_type_id", nullable = false, unique = true)
    private Integer eventTypeId;

    @NotBlank
    @Column(name = "code", nullable = false, unique = true, length = 64, updatable = false)
    private String code;

    @NotBlank
    @Column(name = "name", nullable = false)
    private String name;

    @NotBlank
    @Column(name = "category", nullable = false, length = 64)
    private String category;

    @NotBlank
    @Column(name = "severity", nullable = false, length = 32)
    private String severity;

    @NotBlank
    @Column(name = "description", nullable = false, length = 500)
    private String description;

    @NotNull
    @Column(name = "triggers_immediate_alert", nullable = false)
    private Boolean triggersImmediateAlert;

    public static AuditEventType constructEntity(
            String code,
            String name,
            String category,
            String severity,
            String description,
            Boolean triggersImmediateAlert) {
        Objects.requireNonNull(code, "Audit event code must not be null");
        Objects.requireNonNull(name, "Audit event name must not be null");
        Objects.requireNonNull(category, "Audit event category must not be null");
        Objects.requireNonNull(severity, "Audit event severity must not be null");
        AuditEventType eventType = new AuditEventType();
        eventType.code = code.trim().toUpperCase();
        eventType.name = name.trim();
        eventType.category = category.trim().toUpperCase();
        eventType.severity = severity.trim().toUpperCase();
        eventType.description = description != null ? description.trim() : "";
        eventType.triggersImmediateAlert = Boolean.TRUE.equals(triggersImmediateAlert);
        return eventType;
    }

    public void updateMetadata(String name, String description, Boolean triggersImmediateAlert) {
        if (name != null && !name.isBlank()) {
            this.name = name.trim();
        }
        if (description != null) {
            this.description = description.trim();
        }
        if (triggersImmediateAlert != null) {
            this.triggersImmediateAlert = triggersImmediateAlert;
        }
    }
}

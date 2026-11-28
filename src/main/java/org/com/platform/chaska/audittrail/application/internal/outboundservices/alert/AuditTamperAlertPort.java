package org.com.platform.chaska.audittrail.application.internal.outboundservices.alert;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditTamperAlert;

/**
 * Outbound port for emitting out-of-band forensic tamper alerts without mutating the
 * {@code immutable_audit_logs} chain under investigation.
 */
public interface AuditTamperAlertPort {

    void emitTamperAlert(AuditTamperAlert alert);
}

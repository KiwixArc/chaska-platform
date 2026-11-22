package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;

@Schema(description = "Request payload to reject a pending signature slot with a mandatory reason")
public record RejectSignatureSlotResource(
        @NotBlank
        @Schema(description = "Formal rejection rationale audited in ImmutableAuditLog", example = "El monto consignado en el contrato requiere revisión de presupuesto.")
        String rejectionReason
) {
}

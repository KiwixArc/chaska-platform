package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import java.util.List;
import java.util.UUID;

/**
 * Domain projection representing an active institutional User eligible to sign or review
 * a DocumentVersion according to department hierarchy and RBAC permissions.
 */
public record EligibleSignerSummary(
        UUID userId,
        String fullName,
        String dni,
        String email,
        String businessProfileName,
        String departmentName,
        List<SignatureRole> eligibleRoles
) {
}

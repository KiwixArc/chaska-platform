package org.com.platform.chaska.iam.domain.model.valueobjects;

import java.util.Arrays;
import java.util.Optional;

/**
 * Atomic capability-based system permissions formatted as {@code resource:action}.
 * <p>
 * Decouples REST endpoint authorization guards ({@code @PreAuthorize("hasAuthority('...')")})
 * from organizational job titles ({@code BusinessProfile}) and macro governance archetypes ({@code RoleType}),
 * strictly enforcing the Principle of Least Privilege and Segregation of Duties (NIST SP 800-207).
 */
public enum SystemPermission {

    // IAM Account Identity Provisioning & Inspection
    ACCOUNTS_CREATE("accounts:create"),
    ACCOUNTS_READ("accounts:read"),

    // Institutional User Directory Operations (HR & Collaborator Management)
    USERS_READ("users:read"),
    USERS_SEARCH("users:search"),
    USERS_UPDATE("users:update"),

    // Organizational Structure Management (Organizations & Hierarchical Departments)
    ORGANIZATIONS_MANAGE("organizations:manage"),

    // Zero Trust Security Governance (Roles, BusinessProfiles & ABAC AccessPolicies)
    SECURITY_READ("security:read"),
    SECURITY_MANAGE("security:manage"),

    // Archival Document Lifecycle & PAdES-LTV Digital Signature Operations
    DOCUMENTS_CREATE("documents:create"),
    DOCUMENTS_REVIEW("documents:review"),
    DOCUMENTS_SIGN("documents:sign"),

    // Forensic Audit Trail & Cryptographic Chain Verification
    AUDIT_READ("audit:read"),
    AUDIT_VERIFY("audit:verify"),
    AUDIT_MANAGE("audit:manage");

    private final String authority;

    SystemPermission(String authority) {
        this.authority = authority;
    }

    public String getAuthority() {
        return authority;
    }

    public static Optional<SystemPermission> fromAuthority(String value) {
        if (value == null || value.isBlank()) {
            return Optional.empty();
        }
        String normalized = value.trim();
        return Arrays.stream(values())
                .filter(p -> p.authority.equalsIgnoreCase(normalized) || p.name().equalsIgnoreCase(normalized))
                .findFirst();
    }
}


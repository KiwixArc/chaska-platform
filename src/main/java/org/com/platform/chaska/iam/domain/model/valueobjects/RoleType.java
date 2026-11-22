package org.com.platform.chaska.iam.domain.model.valueobjects;

import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Macro institutional governance and UI persona archetypes defined for Project Ch'asca.
 * <p>
 * Responsibilities of {@code RoleType}:
 * 1. High-level Segregation of Duties (SoD) and ISO 15489 / 23081 governance categorization.
 * 2. Frontend workspace/navigation persona routing in the React SPA.
 * 3. Canonical baseline template of {@link SystemPermission} when a {@code Role} is created without custom permissions.
 * <p>
 * Note: Individual REST endpoints are guarded by atomic {@link SystemPermission} authorities, never directly by {@code RoleType}.
 */
public enum RoleType {

    ADMINISTRATOR(EnumSet.of(
            SystemPermission.ACCOUNTS_CREATE,
            SystemPermission.ACCOUNTS_READ,
            SystemPermission.USERS_READ,
            SystemPermission.USERS_SEARCH,
            SystemPermission.USERS_UPDATE,
            SystemPermission.ORGANIZATIONS_MANAGE,
            SystemPermission.SECURITY_READ,
            SystemPermission.SECURITY_MANAGE,
            SystemPermission.AUDIT_READ,
            SystemPermission.AUDIT_VERIFY,
            SystemPermission.AUDIT_MANAGE
    )),

    CREATOR(EnumSet.of(
            SystemPermission.DOCUMENTS_CREATE
    )),

    REVIEWER(EnumSet.of(
            SystemPermission.DOCUMENTS_REVIEW,
            SystemPermission.USERS_SEARCH
    )),

    SIGNER(EnumSet.of(
            SystemPermission.DOCUMENTS_SIGN,
            SystemPermission.USERS_SEARCH
    )),

    AUDITOR(EnumSet.of(
            SystemPermission.ACCOUNTS_READ,
            SystemPermission.USERS_READ,
            SystemPermission.USERS_SEARCH,
            SystemPermission.SECURITY_READ,
            SystemPermission.AUDIT_READ,
            SystemPermission.AUDIT_VERIFY
    ));

    private final Set<SystemPermission> defaultPermissions;

    RoleType(Set<SystemPermission> defaultPermissions) {
        this.defaultPermissions = Collections.unmodifiableSet(defaultPermissions);
    }

    public Set<SystemPermission> getDefaultPermissions() {
        return defaultPermissions;
    }

    public static Set<SystemPermission> resolveDefaultPermissionsFor(Collection<RoleType> roleTypes) {
        if (roleTypes == null || roleTypes.isEmpty()) {
            return Collections.emptySet();
        }
        return roleTypes.stream()
                .filter(Objects::nonNull)
                .flatMap(type -> type.getDefaultPermissions().stream())
                .collect(Collectors.toUnmodifiableSet());
    }
}

package org.com.platform.chaska.iam.infrastructure.authorization.evaluators;

import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.entities.AccessPolicy;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.SecurityContext;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Dynamic Attribute-Based Access Control (ABAC) Policy Evaluator for Project Ch'asca.
 * <p>
 * Evaluates fine-grained business access rules (resource sensitivity, organizational department,
 * IP range, operating schedule, and DNIe 3.0 Step-Up PIN presence) directly within SpEL expressions:
 * e.g., {@code @PreAuthorize("@zeroTrustEvaluator.canAccess('RESTRICTED', #departmentId)")}.
 */
@Slf4j
@Component("zeroTrustEvaluator")
public class ZeroTrustPolicyEvaluator {

    private final AccountRepository accountRepository;

    /**
     * Constructs the ABAC evaluator with account repository access to inspect active roles,
     * assigned departments, and {@link AccessPolicy} rules.
     *
     * @param accountRepository repository for loading the caller's {@link Account} and policies
     */
    public ZeroTrustPolicyEvaluator(AccountRepository accountRepository) {
        this.accountRepository = accountRepository;
    }

    /**
     * Evaluates ABAC access against a target {@link ConfidentialityLevel} without department restriction.
     *
     * @param sensitivityLevelName target {@link ConfidentialityLevel} name
     * @return {@code true} if authorized, {@code false} otherwise
     */
    public boolean canAccessSensitivity(String sensitivityLevelName) {
        return canAccess(sensitivityLevelName, null);
    }

    /**
     * Evaluates ABAC access for a target organizational department at {@code INTERNAL} sensitivity.
     *
     * @param targetDepartmentId target department identifier
     * @return {@code true} if authorized, {@code false} otherwise
     */
    public boolean canAccessDepartment(Integer targetDepartmentId) {
        return canAccess(ConfidentialityLevel.INTERNAL.name(), targetDepartmentId);
    }

    /**
     * Evaluates dynamic ABAC authorization combining caller {@link SecurityContext}, NIST
     * Segregation of Duties clearance ({@code security:manage}), departmental membership, and
     * role-attached {@link AccessPolicy} constraints (sensitivity, IP range, schedule, and Step-Up PIN).
     *
     * @param sensitivityLevelName target {@link ConfidentialityLevel} name (defaults to {@code RESTRICTED} if invalid)
     * @param targetDepartmentId   optional target department identifier
     * @return {@code true} if at least one policy grants access or caller holds full security clearance
     */
    public boolean canAccess(String sensitivityLevelName, Integer targetDepartmentId) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()) {
            log.warn("[ZeroTrustEvaluator] Denied: No authenticated principal in SecurityContext");
            return false;
        }

        Object details = authentication.getDetails();
        if (details instanceof SecurityContext zeroTrustContext) {
            // Only true Security Governance Administrators (security:manage) hold unconditional ABAC clearance;
            // scoped administrative roles (e.g. HR Specialist / HR Manager) remain subject to ABAC evaluation.
            if (zeroTrustContext.hasFullSecurityClearance()) {
                return true;
            }
        } else {
            boolean hasPlatformSecurityAuthority = authentication.getAuthorities().stream()
                    .anyMatch(a -> a.getAuthority().equals(SystemPermission.SECURITY_MANAGE.getAuthority())
                            || a.getAuthority().equals("ROLE_ADMINISTRATOR"));
            if (hasPlatformSecurityAuthority) {
                return true;
            }
            log.warn("[ZeroTrustEvaluator] Denied: Authentication details is not a Zero Trust SecurityContext");
            return false;
        }

        ConfidentialityLevel targetSensitivity;
        try {
            targetSensitivity = ConfidentialityLevel.valueOf(sensitivityLevelName.trim().toUpperCase());
        } catch (Exception ex) {
            targetSensitivity = ConfidentialityLevel.RESTRICTED;
        }

        UUID accountId = zeroTrustContext.accountId();
        Optional<Account> accountOpt = accountRepository.findById(accountId);
        if (accountOpt.isEmpty() || !Boolean.TRUE.equals(accountOpt.get().getIsActive())) {
            log.warn("[ZeroTrustEvaluator] Denied: Account {} does not exist or is inactive", accountId);
            return false;
        }

        Account account = accountOpt.get();
        if (account.getBusinessProfile() == null || account.getBusinessProfile().getRoles().isEmpty()) {
            log.warn("[ZeroTrustEvaluator] Denied: Account {} has no BusinessProfile or Roles assigned", accountId);
            return false;
        }

        // Departmental clearance check
        if (targetDepartmentId != null) {
            boolean departmentAllowed = account.getBusinessProfile().getRoles().stream()
                    .anyMatch(role -> role.getDepartments().isEmpty()
                            || role.getDepartments().stream().anyMatch(d -> d.getDepartmentId().equals(targetDepartmentId)));
            if (!departmentAllowed) {
                log.warn("[ZeroTrustEvaluator] Denied: User not authorized for target department {}", targetDepartmentId);
                return false;
            }
        }

        List<AccessPolicy> applicablePolicies = account.getBusinessProfile().getRoles().stream()
                .filter(Objects::nonNull)
                .flatMap(role -> role.getAccessPolicies().stream())
                .toList();

        if (applicablePolicies.isEmpty()) {
            log.warn("[ZeroTrustEvaluator] Denied: No AccessPolicies attached to roles for account {}", accountId);
            return false;
        }

        // Prepare updated context matching target operation
        SecurityContext evaluationContext = new SecurityContext(
                zeroTrustContext.accountId(),
                zeroTrustContext.userId(),
                zeroTrustContext.activeRoles(),
                zeroTrustContext.activePermissions(),
                zeroTrustContext.departmentId(),
                targetSensitivity,
                zeroTrustContext.isPinReauthenticated(),
                zeroTrustContext.isHardwareCardPresent(),
                zeroTrustContext.clientIpAddress(),
                zeroTrustContext.evaluationTimestamp()
        );

        for (AccessPolicy policy : applicablePolicies) {
            if (policy.evaluateAccess(evaluationContext)) {
                return true;
            }
        }

        log.warn("[ZeroTrustEvaluator] Denied: Account {} failed all AccessPolicy evaluations for sensitivity {} and dept {}",
                accountId, targetSensitivity, targetDepartmentId);
        return false;
    }
}

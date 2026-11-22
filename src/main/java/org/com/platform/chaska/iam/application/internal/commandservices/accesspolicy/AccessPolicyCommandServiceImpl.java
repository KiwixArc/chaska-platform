package org.com.platform.chaska.iam.application.internal.commandservices.accesspolicy;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccessPolicyCommand;
import org.com.platform.chaska.iam.domain.model.entities.AccessPolicy;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.repositories.AccessPolicyRepository;
import org.com.platform.chaska.iam.domain.repositories.RoleRepository;
import org.com.platform.chaska.iam.domain.services.AccessPolicyCommandService;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Service
@Transactional
public class AccessPolicyCommandServiceImpl implements AccessPolicyCommandService {

    private final AccessPolicyRepository accessPolicyRepository;
    private final RoleRepository roleRepository;
    private final AuditTrailExternalService auditTrailExternalService;

    public AccessPolicyCommandServiceImpl(
            AccessPolicyRepository accessPolicyRepository,
            RoleRepository roleRepository
    ) {
        this(accessPolicyRepository, roleRepository, null);
    }

    @Autowired
    public AccessPolicyCommandServiceImpl(
            AccessPolicyRepository accessPolicyRepository,
            RoleRepository roleRepository,
            AuditTrailExternalService auditTrailExternalService
    ) {
        this.accessPolicyRepository = accessPolicyRepository;
        this.roleRepository = roleRepository;
        this.auditTrailExternalService = auditTrailExternalService;
    }

    @Override
    public Optional<AccessPolicy> handle(CreateAccessPolicyCommand command) {
        Role role = roleRepository.findById(command.roleId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity("Role", command.roleId(), "el rol especificado"));
        AccessPolicy policy = AccessPolicy.constructEntityFromCommand(command, role);
        AccessPolicy savedPolicy = accessPolicyRepository.save(policy);
        role.addAccessPolicy(savedPolicy);

        if (auditTrailExternalService != null) {
            auditTrailExternalService.enqueueIamEvent(
                    null,
                    "ACCESS_POLICY_CHANGED",
                    String.format("Provisioned ABAC AccessPolicy for role '%s' (sensitivity=%s, requiresPinReauth=%s)",
                            role.getRoleName(),
                            savedPolicy.getResourceSensitivity(),
                            savedPolicy.getRequiresPinReauth()),
                    ResourceType.ACCESS_POLICY,
                    String.valueOf(savedPolicy.getPolicyId()),
                    null,
                    String.format("role=%s, sensitivity=%s, requiresPinReauth=%s",
                            role.getRoleName(), savedPolicy.getResourceSensitivity(), savedPolicy.getRequiresPinReauth())
            );
        }

        return Optional.of(savedPolicy);
    }
}


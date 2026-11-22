package org.com.platform.chaska.iam.application.internal.commandservices.role;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.iam.domain.model.commands.CreateRoleCommand;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.repositories.RoleRepository;
import org.com.platform.chaska.iam.domain.services.RoleCommandService;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Service
@Transactional
public class RoleCommandServiceImpl implements RoleCommandService {

    private final RoleRepository roleRepository;
    private final AuditTrailExternalService auditTrailExternalService;

    public RoleCommandServiceImpl(RoleRepository roleRepository) {
        this(roleRepository, null);
    }

    @Autowired
    public RoleCommandServiceImpl(
            RoleRepository roleRepository,
            AuditTrailExternalService auditTrailExternalService
    ) {
        this.roleRepository = roleRepository;
        this.auditTrailExternalService = auditTrailExternalService;
    }

    @Override
    public Optional<Role> handle(CreateRoleCommand command) {
        if (roleRepository.existsByRoleName(command.roleName())) {
            throw ResourceConflictException.forDuplicateField(
                    "Role",
                    "roleName",
                    command.roleName(),
                    "Ya existe un rol del sistema registrado con ese nombre."
            );
        }
        Role role = Role.constructEntityFromCommand(command);
        Role saved = roleRepository.save(role);

        if (auditTrailExternalService != null) {
            auditTrailExternalService.enqueueIamEvent(
                    null,
                    "ROLE_CREATED",
                    String.format("Created system role '%s' (type=%s)", saved.getRoleName(), saved.getRoleType()),
                    ResourceType.ROLE,
                    String.valueOf(saved.getRoleId()),
                    null,
                    String.format("roleName=%s, roleType=%s", saved.getRoleName(), saved.getRoleType())
            );
        }
        return Optional.of(saved);
    }
}


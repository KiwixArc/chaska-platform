package org.com.platform.chaska.iam.application.internal.commandservices.businessprofile;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.commands.CreateBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.repositories.BusinessProfileRepository;
import org.com.platform.chaska.iam.domain.repositories.RoleRepository;
import org.com.platform.chaska.iam.domain.services.BusinessProfileCommandService;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collections;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

@Service
@Transactional
public class BusinessProfileCommandServiceImpl implements BusinessProfileCommandService {

    private final BusinessProfileRepository businessProfileRepository;
    private final RoleRepository roleRepository;
    private final AuditTrailExternalService auditTrailExternalService;

    public BusinessProfileCommandServiceImpl(
            BusinessProfileRepository businessProfileRepository,
            RoleRepository roleRepository
    ) {
        this(businessProfileRepository, roleRepository, null);
    }

    @Autowired
    public BusinessProfileCommandServiceImpl(
            BusinessProfileRepository businessProfileRepository,
            RoleRepository roleRepository,
            AuditTrailExternalService auditTrailExternalService
    ) {
        this.businessProfileRepository = businessProfileRepository;
        this.roleRepository = roleRepository;
        this.auditTrailExternalService = auditTrailExternalService;
    }

    @Override
    public Optional<BusinessProfile> handle(CreateBusinessProfileCommand command) {
        if (businessProfileRepository.existsByBusinessProfileName(command.businessProfileName())) {
            throw ResourceConflictException.forDuplicateField(
                    "BusinessProfile",
                    "businessProfileName",
                    command.businessProfileName(),
                    "Ya existe un perfil de negocio registrado con ese nombre."
            );
        }
        Set<Role> assignedRoles = (command.roleIds() == null || command.roleIds().isEmpty())
                ? Collections.emptySet()
                : roleRepository.findAllByIdIn(command.roleIds());

        BusinessProfile profile = BusinessProfile.constructEntityFromCommand(command, assignedRoles);
        BusinessProfile saved = businessProfileRepository.save(profile);

        if (auditTrailExternalService != null) {
            String roleNames = assignedRoles.stream().map(Role::getRoleName).sorted().collect(Collectors.joining(","));
            auditTrailExternalService.enqueueIamEvent(
                    null,
                    "BUSINESS_PROFILE_CREATED",
                    String.format("Created BusinessProfile '%s' with roles [%s]",
                            saved.getBusinessProfileName(), roleNames),
                    ResourceType.BUSINESS_PROFILE,
                    String.valueOf(saved.getBusinessProfileId()),
                    null,
                    String.format("name=%s, roles=[%s]", saved.getBusinessProfileName(), roleNames)
            );
        }
        return Optional.of(saved);
    }
}


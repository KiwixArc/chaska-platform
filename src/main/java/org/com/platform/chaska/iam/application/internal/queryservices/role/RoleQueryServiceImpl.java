package org.com.platform.chaska.iam.application.internal.queryservices.role;

import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.queries.GetAllRolesQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetRoleByTypeQuery;
import org.com.platform.chaska.iam.domain.repositories.RoleRepository;
import org.com.platform.chaska.iam.domain.services.RoleQueryService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Service
@Transactional(readOnly = true)
public class RoleQueryServiceImpl implements RoleQueryService {

    private final RoleRepository roleRepository;

    public RoleQueryServiceImpl(RoleRepository roleRepository) {
        this.roleRepository = roleRepository;
    }

    @Override
    public Optional<Role> handle(GetRoleByTypeQuery query) {
        return roleRepository.findByRoleType(query.roleType());
    }

    @Override
    public List<Role> handle(GetAllRolesQuery query) {
        return roleRepository.findAll();
    }
}


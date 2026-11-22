package org.com.platform.chaska.iam.domain.repositories;

import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;

public interface RoleRepository extends DomainRepository<Role, Long> {

    Optional<Role> findByRoleType(RoleType roleType);

    Optional<Role> findByRoleName(String roleName);

    boolean existsByRoleName(String roleName);

    Set<Role> findAllByIdIn(Collection<Long> roleIds);

    List<Role> findAll();
}


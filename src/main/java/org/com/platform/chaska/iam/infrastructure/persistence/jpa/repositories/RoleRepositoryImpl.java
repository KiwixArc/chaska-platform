package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.repositories.RoleRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;

@Repository
public class RoleRepositoryImpl extends BaseJpaRepository<Role, Long> implements RoleRepository {

    private final JpaRoleRepository jpaRoleRepository;

    public RoleRepositoryImpl(JpaRoleRepository jpaRoleRepository) {
        super(jpaRoleRepository);
        this.jpaRoleRepository = jpaRoleRepository;
    }

    @Override
    public Optional<Role> findByRoleType(RoleType roleType) {
        return jpaRoleRepository.findByRoleType(roleType);
    }

    @Override
    public Optional<Role> findByRoleName(String roleName) {
        return jpaRoleRepository.findByRoleName(roleName);
    }

    @Override
    public boolean existsByRoleName(String roleName) {
        return jpaRoleRepository.existsByRoleName(roleName);
    }

    @Override
    public Set<Role> findAllByIdIn(Collection<Long> roleIds) {
        return jpaRoleRepository.findAllByRoleIdIn(roleIds);
    }

    @Override
    public List<Role> findAll() {
        return jpaRoleRepository.findAll();
    }
}


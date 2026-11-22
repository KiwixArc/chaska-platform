package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.entities.AccessPolicy;
import org.com.platform.chaska.iam.domain.repositories.AccessPolicyRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

@Repository
public class AccessPolicyRepositoryImpl extends BaseJpaRepository<AccessPolicy, UUID> implements AccessPolicyRepository {

    private final JpaAccessPolicyRepository jpaAccessPolicyRepository;

    public AccessPolicyRepositoryImpl(JpaAccessPolicyRepository jpaAccessPolicyRepository) {
        super(jpaAccessPolicyRepository);
        this.jpaAccessPolicyRepository = jpaAccessPolicyRepository;
    }

    @Override
    public List<AccessPolicy> findAllByRoleId(Long roleId) {
        return jpaAccessPolicyRepository.findAllByRole_RoleId(roleId);
    }
}


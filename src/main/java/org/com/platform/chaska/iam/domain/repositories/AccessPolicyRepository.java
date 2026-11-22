package org.com.platform.chaska.iam.domain.repositories;

import org.com.platform.chaska.iam.domain.model.entities.AccessPolicy;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.List;
import java.util.UUID;

public interface AccessPolicyRepository extends DomainRepository<AccessPolicy, UUID> {

    List<AccessPolicy> findAllByRoleId(Long roleId);
}


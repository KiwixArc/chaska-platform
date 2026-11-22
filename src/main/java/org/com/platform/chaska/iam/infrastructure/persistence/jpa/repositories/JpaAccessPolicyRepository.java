package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.entities.AccessPolicy;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

@Repository
public interface JpaAccessPolicyRepository extends JpaRepository<AccessPolicy, UUID> {

    List<AccessPolicy> findAllByRole_RoleId(Long roleId);
}


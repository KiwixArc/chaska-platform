package org.com.platform.chaska.iam.application.internal.queryservices.accesspolicy;

import org.com.platform.chaska.iam.domain.model.entities.AccessPolicy;
import org.com.platform.chaska.iam.domain.model.queries.GetAccessPoliciesByRoleIdQuery;
import org.com.platform.chaska.iam.domain.repositories.AccessPolicyRepository;
import org.com.platform.chaska.iam.domain.services.AccessPolicyQueryService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
@Transactional(readOnly = true)
public class AccessPolicyQueryServiceImpl implements AccessPolicyQueryService {

    private final AccessPolicyRepository accessPolicyRepository;

    public AccessPolicyQueryServiceImpl(AccessPolicyRepository accessPolicyRepository) {
        this.accessPolicyRepository = accessPolicyRepository;
    }

    @Override
    public List<AccessPolicy> handle(GetAccessPoliciesByRoleIdQuery query) {
        return accessPolicyRepository.findAllByRoleId(query.roleId());
    }
}


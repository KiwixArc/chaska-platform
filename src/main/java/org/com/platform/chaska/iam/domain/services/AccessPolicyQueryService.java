package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.entities.AccessPolicy;
import org.com.platform.chaska.iam.domain.model.queries.GetAccessPoliciesByRoleIdQuery;

import java.util.List;

public interface AccessPolicyQueryService {

    List<AccessPolicy> handle(GetAccessPoliciesByRoleIdQuery query);
}


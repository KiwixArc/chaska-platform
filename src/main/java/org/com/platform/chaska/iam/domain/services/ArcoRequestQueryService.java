package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.aggregates.ArcoRequest;
import org.com.platform.chaska.iam.domain.model.queries.GetArcoRequestsByUserIdQuery;

import java.util.List;

public interface ArcoRequestQueryService {

    List<ArcoRequest> handle(GetArcoRequestsByUserIdQuery query);
}


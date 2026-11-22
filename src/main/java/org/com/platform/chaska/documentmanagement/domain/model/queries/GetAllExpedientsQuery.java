package org.com.platform.chaska.documentmanagement.domain.model.queries;

import java.util.UUID;

public record GetAllExpedientsQuery(Integer departmentId, UUID documentSeriesId) {
    public GetAllExpedientsQuery() {
        this(null, null);
    }
}

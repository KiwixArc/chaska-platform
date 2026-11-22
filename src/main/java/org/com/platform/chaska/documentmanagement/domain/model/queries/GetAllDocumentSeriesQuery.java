package org.com.platform.chaska.documentmanagement.domain.model.queries;

public record GetAllDocumentSeriesQuery(Integer departmentId) {
    public GetAllDocumentSeriesQuery() {
        this(null);
    }
}

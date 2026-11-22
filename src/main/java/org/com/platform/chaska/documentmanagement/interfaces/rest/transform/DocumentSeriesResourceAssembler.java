package org.com.platform.chaska.documentmanagement.interfaces.rest.transform;

import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateSeriesCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.CreateDocumentSeriesResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.DocumentSeriesResource;

public final class DocumentSeriesResourceAssembler {

    private DocumentSeriesResourceAssembler() {
    }

    public static CreateSeriesCommand toCommandFromResource(CreateDocumentSeriesResource resource) {
        return new CreateSeriesCommand(
                resource.departmentId(),
                resource.seriesCode(),
                resource.name(),
                resource.description(),
                resource.documentaryValue(),
                resource.retentionYears()
        );
    }

    public static DocumentSeriesResource toResourceFromEntity(DocumentSeries entity, long associatedExpedientsCount) {
        return new DocumentSeriesResource(
                entity.getDocumentSeriesId(),
                entity.getSeriesCode(),
                entity.getSeriesName() != null ? entity.getSeriesName().getSeriesName() : null,
                entity.getDescription(),
                entity.getDocumentaryValue(),
                entity.getRetentionYears(),
                entity.getDepartment() != null ? entity.getDepartment().getDepartmentId() : null,
                entity.getDepartment() != null ? entity.getDepartment().getName() : null,
                associatedExpedientsCount
        );
    }
}

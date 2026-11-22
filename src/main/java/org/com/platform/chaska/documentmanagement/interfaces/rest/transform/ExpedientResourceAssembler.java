package org.com.platform.chaska.documentmanagement.interfaces.rest.transform;

import org.com.platform.chaska.documentmanagement.domain.model.aggregates.Expedient;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateExpedientCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.CreateExpedientResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.ExpedientResource;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;

public final class ExpedientResourceAssembler {

    private ExpedientResourceAssembler() {
    }

    public static CreateExpedientCommand toCommandFromResource(CreateExpedientResource resource) {
        return new CreateExpedientCommand(
                resource.documentSeriesId(),
                resource.code(),
                resource.title(),
                resource.description(),
                resource.confidentialityLevel() != null ? resource.confidentialityLevel() : ConfidentialityLevel.INTERNAL
        );
    }

    public static ExpedientResource toResourceFromEntity(Expedient entity) {
        return toResourceFromEntity(entity, 0L);
    }

    public static ExpedientResource toResourceFromEntity(Expedient entity, long documentsCount) {
        DocumentSeries series = entity.getSeries();
        return new ExpedientResource(
                entity.getExpedientId(),
                entity.getCode(),
                entity.getTitle() != null ? entity.getTitle() : entity.getDescription(),
                entity.getDescription(),
                entity.getStatus() != null ? entity.getStatus().name() : "OPEN",
                entity.getConfidentialityLevel() != null ? entity.getConfidentialityLevel() : ConfidentialityLevel.INTERNAL,
                entity.getRetentionExpiryDate(),
                series != null ? series.getDocumentSeriesId() : null,
                series != null ? series.getSeriesCode() : null,
                series != null && series.getSeriesName() != null ? series.getSeriesName().getSeriesName() : null,
                series != null && series.getDepartment() != null ? series.getDepartment().getDepartmentId() : null,
                series != null && series.getDepartment() != null ? series.getDepartment().getName() : null,
                documentsCount,
                entity.getCreatedAt()
        );
    }
}

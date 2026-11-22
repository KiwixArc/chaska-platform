package org.com.platform.chaska.documentmanagement.domain.model.commands;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

public record CreateSeriesCommand(
        @NotNull Integer departmentId,
        String seriesCode,
        @NotBlank String seriesName,
        String description,
        String documentaryValue,
        @NotNull @Min(1) Integer retentionYears
) {
    public CreateSeriesCommand(
            Integer departmentId,
            String seriesName,
            Integer retentionYears
    ) {
        this(departmentId, null, seriesName, null, "LEGAL / ADMINISTRATIVO", retentionYears);
    }
}


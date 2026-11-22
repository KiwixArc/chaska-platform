package org.com.platform.chaska.documentmanagement.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateSeriesCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;

import java.time.LocalDateTime;
import java.util.Objects;
import java.util.UUID;

/**
 * Departmental archival document series defining legal retention periods (ISO 15489-1).
 */
@Entity
@Table(name = "document_series")
@Getter
@ToString(exclude = {"department", "seriesName"})
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class DocumentSeries {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "document_series_id", nullable = false, unique = true)
    private UUID documentSeriesId;

    @NotNull
    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "department_id", nullable = false)
    private Department department;

    @NotNull
    @ManyToOne(fetch = FetchType.EAGER, cascade = CascadeType.PERSIST)
    @JoinColumn(name = "series_id", nullable = false)
    private Series seriesName;

    @Column(name = "series_code", length = 40)
    private String seriesCode;

    @Column(name = "description", length = 500)
    private String description;

    @Column(name = "documentary_value", length = 60)
    private String documentaryValue;

    @NotNull
    @Min(1)
    @Column(name = "retention_years", nullable = false)
    private Integer retentionYears;

    public static DocumentSeries constructEntityFromCommand(
            CreateSeriesCommand command,
            Department department,
            Series series
    ) {
        Objects.requireNonNull(command, "CreateSeriesCommand must not be null");
        Objects.requireNonNull(department, "Department must not be null");
        Objects.requireNonNull(series, "Series must not be null");
        DocumentSeries documentSeries = new DocumentSeries();
        documentSeries.department = department;
        documentSeries.seriesName = series;
        documentSeries.seriesCode = (command.seriesCode() != null && !command.seriesCode().isBlank())
                ? command.seriesCode().trim().toUpperCase()
                : generateDefaultSeriesCode(department, series);
        documentSeries.description = (command.description() != null && !command.description().isBlank())
                ? command.description().trim()
                : series.getSeriesName();
        documentSeries.documentaryValue = (command.documentaryValue() != null && !command.documentaryValue().isBlank())
                ? command.documentaryValue().trim()
                : "LEGAL / ADMINISTRATIVO";
        documentSeries.retentionYears = command.retentionYears();
        return documentSeries;
    }

    private static String generateDefaultSeriesCode(Department department, Series series) {
        String deptPrefix = department != null && department.getName() != null && department.getName().length() >= 3
                ? department.getName().replaceAll("[^A-Za-z]", "").toUpperCase()
                : "GEN";
        if (deptPrefix.length() > 3) {
            deptPrefix = deptPrefix.substring(0, 3);
        }
        int hash = Math.abs(series.getSeriesName().hashCode() % 90) + 10;
        return "SER-" + deptPrefix + "-" + hash;
    }

    public LocalDateTime calculateRetentionExpiry(LocalDateTime creationDate) {
        Objects.requireNonNull(creationDate, "Creation date must not be null");
        return creationDate.plusYears(this.retentionYears);
    }
}


package org.com.platform.chaska.documentmanagement.application.internal.commandservices.series;

import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateSeriesCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.documentmanagement.domain.model.entities.Series;
import org.com.platform.chaska.documentmanagement.domain.repositories.DocumentSeriesRepository;
import org.com.platform.chaska.documentmanagement.domain.repositories.SeriesRepository;
import org.com.platform.chaska.documentmanagement.domain.services.DocumentSeriesCommandService;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

/**
 * Application command service responsible for provisioning {@link DocumentSeries} archival
 * classifications bound to an organizational {@link Department} and reusable {@link Series} taxonomy.
 */
@Service
@Transactional
public class DocumentSeriesCommandServiceImpl implements DocumentSeriesCommandService {

    private final DocumentSeriesRepository documentSeriesRepository;
    private final SeriesRepository seriesRepository;
    private final UsersExternalService usersExternalService;

    /**
     * Constructs the service with archival repositories and the Users ACL adapter.
     *
     * @param documentSeriesRepository repository for {@link DocumentSeries} entities
     * @param seriesRepository         repository for canonical {@link Series} names
     * @param usersExternalService     ACL service verifying target {@link Department} existence
     */
    public DocumentSeriesCommandServiceImpl(
            DocumentSeriesRepository documentSeriesRepository,
            SeriesRepository seriesRepository,
            UsersExternalService usersExternalService
    ) {
        this.documentSeriesRepository = documentSeriesRepository;
        this.seriesRepository = seriesRepository;
        this.usersExternalService = usersExternalService;
    }

    /**
     * Creates a new {@link DocumentSeries} after validating target department existence and series
     * code uniqueness, reusing or creating the canonical {@link Series} classification entry.
     *
     * @param command series creation command
     * @return the persisted {@link DocumentSeries} wrapped in {@link Optional}
     */
    @Override
    public Optional<DocumentSeries> handle(CreateSeriesCommand command) {
        Department department = usersExternalService.fetchDepartmentById(command.departmentId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "Department",
                        command.departmentId(),
                        "el departamento institucional"
                ));

        if (command.seriesCode() != null && !command.seriesCode().isBlank()) {
            String normalizedCode = command.seriesCode().trim().toUpperCase();
            if (documentSeriesRepository.existsBySeriesCode(normalizedCode)) {
                throw ResourceConflictException.forDuplicateField(
                        "DocumentSeries",
                        "seriesCode",
                        normalizedCode,
                        "Ya existe una serie documental registrada con el código ingresado."
                );
            }
        }

        String trimmedName = command.seriesName().trim();
        Series series = seriesRepository.findBySeriesName(trimmedName)
                .orElseGet(() -> seriesRepository.save(Series.create(trimmedName)));

        DocumentSeries documentSeries = DocumentSeries.constructEntityFromCommand(command, department, series);
        return Optional.of(documentSeriesRepository.save(documentSeries));
    }
}

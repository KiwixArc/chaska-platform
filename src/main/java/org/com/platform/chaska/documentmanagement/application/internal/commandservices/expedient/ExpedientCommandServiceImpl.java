package org.com.platform.chaska.documentmanagement.application.internal.commandservices.expedient;

import org.com.platform.chaska.documentmanagement.domain.model.aggregates.Expedient;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CloseExpedientCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateExpedientCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.documentmanagement.domain.repositories.DocumentSeriesRepository;
import org.com.platform.chaska.documentmanagement.domain.repositories.ExpedientRepository;
import org.com.platform.chaska.documentmanagement.domain.services.ExpedientCommandService;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Year;
import java.util.Optional;

@Service
@Transactional
public class ExpedientCommandServiceImpl implements ExpedientCommandService {

    private final ExpedientRepository expedientRepository;
    private final DocumentSeriesRepository documentSeriesRepository;

    public ExpedientCommandServiceImpl(
            ExpedientRepository expedientRepository,
            DocumentSeriesRepository documentSeriesRepository
    ) {
        this.expedientRepository = expedientRepository;
        this.documentSeriesRepository = documentSeriesRepository;
    }

    @Override
    public Optional<Expedient> handle(CreateExpedientCommand command) {
        DocumentSeries series = documentSeriesRepository.findById(command.documentSeriesId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "DocumentSeries",
                        command.documentSeriesId(),
                        "la serie documental especificada"
                ));

        String resolvedCode = (command.code() != null && !command.code().isBlank())
                ? command.code().trim().toUpperCase()
                : generateNextExpedientCode();

        if (expedientRepository.existsByCode(resolvedCode)) {
            throw ResourceConflictException.forDuplicateField(
                    "Expedient",
                    "code",
                    resolvedCode,
                    "Ya existe un expediente registrado con el código ingresado."
            );
        }

        CreateExpedientCommand normalizedCommand = new CreateExpedientCommand(
                command.documentSeriesId(),
                resolvedCode,
                command.title(),
                command.description(),
                command.confidentialityLevel()
        );

        Expedient expedient = Expedient.constructEntityFromCommand(normalizedCommand, series);
        return Optional.of(expedientRepository.save(expedient));
    }

    @Override
    public Optional<Expedient> handle(CloseExpedientCommand command) {
        Expedient expedient = expedientRepository.findById(command.expedientId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "Expedient",
                        command.expedientId(),
                        "el expediente institucional"
                ));
        expedient.closeExpedient();
        return Optional.of(expedientRepository.save(expedient));
    }

    private String generateNextExpedientCode() {
        int year = Year.now().getValue();
        int seq = expedientRepository.findAll().size() + 15;
        String candidate = String.format("EXP-%d-%03d", year, seq);
        while (expedientRepository.existsByCode(candidate)) {
            seq++;
            candidate = String.format("EXP-%d-%03d", year, seq);
        }
        return candidate;
    }
}

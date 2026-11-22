package org.com.platform.chaska.documentmanagement.infrastructure.seeding;

import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateExpedientCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateSeriesCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.documentmanagement.domain.repositories.DocumentSeriesRepository;
import org.com.platform.chaska.documentmanagement.domain.repositories.ExpedientRepository;
import org.com.platform.chaska.documentmanagement.domain.services.DocumentSeriesCommandService;
import org.com.platform.chaska.documentmanagement.domain.services.ExpedientCommandService;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.infrastructure.seeding.UsersOrganizationSeeder;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Slf4j
@Component
@Order(4)
public class DocumentManagementSeeder implements ApplicationRunner {

    private final DocumentSeriesRepository documentSeriesRepository;
    private final ExpedientRepository expedientRepository;
    private final DocumentSeriesCommandService documentSeriesCommandService;
    private final ExpedientCommandService expedientCommandService;
    private final UsersExternalService usersExternalService;

    public DocumentManagementSeeder(
            DocumentSeriesRepository documentSeriesRepository,
            ExpedientRepository expedientRepository,
            DocumentSeriesCommandService documentSeriesCommandService,
            ExpedientCommandService expedientCommandService,
            UsersExternalService usersExternalService
    ) {
        this.documentSeriesRepository = documentSeriesRepository;
        this.expedientRepository = expedientRepository;
        this.documentSeriesCommandService = documentSeriesCommandService;
        this.expedientCommandService = expedientCommandService;
        this.usersExternalService = usersExternalService;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        seedDefaultDocumentCatalog();
    }

    public void seedDefaultDocumentCatalog() {
        Department hrDept = usersExternalService.fetchDepartmentByName(UsersOrganizationSeeder.HR_DEPARTMENT_NAME).orElse(null);
        Department talentDept = usersExternalService.fetchDepartmentByName(UsersOrganizationSeeder.HR_TALENT_UNIT_NAME).orElse(null);
        Department welfareDept = usersExternalService.fetchDepartmentByName(UsersOrganizationSeeder.HR_WELFARE_UNIT_NAME).orElse(null);
        Department opsDept = usersExternalService.fetchDepartmentByName(UsersOrganizationSeeder.OPERATIONS_DEPARTMENT_NAME).orElse(null);
        Department rootDept = usersExternalService.fetchDepartmentByName(UsersOrganizationSeeder.ROOT_DEPARTMENT_NAME).orElse(null);

        if (hrDept != null) {
            DocumentSeries serRrhh01 = ensureSeries(
                    hrDept.getDepartmentId(),
                    "SER-RRHH-01",
                    "Contratos Laborales y Convenios",
                    "Contratos sujetos a modalidad, plazo indeterminado y convenios de prácticas pre/profesionales",
                    "LEGAL / ADMINISTRATIVO",
                    10
            );
            DocumentSeries serRrhh02 = ensureSeries(
                    hrDept.getDepartmentId(),
                    "SER-RRHH-02",
                    "Legajos de Trabajadores y Altas",
                    "Expedientes individuales de personal, fichas de ingreso, declaraciones juradas y verificaciones",
                    "LEGAL / HISTÓRICO",
                    15
            );
            DocumentSeries serRrhh03 = ensureSeries(
                    hrDept.getDepartmentId(),
                    "SER-RRHH-03",
                    "Adendas y Modificatorias Contractuales",
                    "Prórrogas contractuales, cambios de puesto, incrementos remunerativos y movilidad funcional",
                    "LEGAL / ADMINISTRATIVO",
                    10
            );
            DocumentSeries serRrhh04 = ensureSeries(
                    hrDept.getDepartmentId(),
                    "SER-RRHH-04",
                    "Memorandos y Resoluciones Internas",
                    "Comunicaciones internas, asignaciones de funciones, licencias y permisos institucionales",
                    "ADMINISTRATIVO",
                    5
            );

            ensureExpedient(
                    serRrhh01,
                    "EXP-2026-011",
                    "Incorporación de Personal Q4",
                    "Expediente de incorporación, contratos iniciales y formatos de alta de nuevos colaboradores del cuarto trimestre",
                    ConfidentialityLevel.CONFIDENTIAL
            );
            ensureExpedient(
                    serRrhh02,
                    "EXP-2026-012",
                    "Legajos de Personal Activo 2026",
                    "Legajos individuales, fichas de ingreso, declaraciones juradas y verificaciones de personal activo",
                    ConfidentialityLevel.INTERNAL
            );
            ensureExpedient(
                    serRrhh03,
                    "EXP-2026-014",
                    "Renovaciones Contractuales 2026",
                    "Adendas de renovación y actualización de condiciones laborales del personal vigente",
                    ConfidentialityLevel.CONFIDENTIAL
            );
            ensureExpedient(
                    serRrhh04,
                    "EXP-2026-008",
                    "Movilidad Interna y Licencias",
                    "Resoluciones y memorandos de rotación departamental, encargaturas y licencias autorizadas",
                    ConfidentialityLevel.INTERNAL
            );
        }

        if (talentDept != null) {
            DocumentSeries serTal01 = ensureSeries(
                    talentDept.getDepartmentId(),
                    "SER-TAL-01",
                    "Procesos de Selección e Inducción",
                    "Convocatorias, actas de evaluación curricular, entrevistas y constancias de inducción",
                    "ADMINISTRATIVO",
                    5
            );
            ensureSeries(
                    talentDept.getDepartmentId(),
                    "SER-TAL-02",
                    "Evaluaciones de Periodo de Prueba",
                    "Informes técnicos de desempeño e indicadores de superación del periodo de prueba",
                    "ADMINISTRATIVO",
                    5
            );

            ensureExpedient(
                    serTal01,
                    "EXP-TAL-2026-001",
                    "Convocatoria Especialistas Q4",
                    "Proceso de reclutamiento, evaluación técnica e inducción de especialistas incorporados en el trimestre",
                    ConfidentialityLevel.INTERNAL
            );
        }

        if (welfareDept != null) {
            ensureSeries(
                    welfareDept.getDepartmentId(),
                    "SER-BIE-01",
                    "Bienestar y Clima Laboral",
                    "Programas de bienestar social, encuestas de clima organizacional y asistencia al colaborador",
                    "ADMINISTRATIVO",
                    5
            );
            DocumentSeries serBie02 = ensureSeries(
                    welfareDept.getDepartmentId(),
                    "SER-BIE-02",
                    "Seguridad y Salud en el Trabajo",
                    "Planes anuales de SST, actas del comité paritario, inspecciones y capacitaciones obligatorias",
                    "LEGAL / NORMATIVO",
                    10
            );

            ensureExpedient(
                    serBie02,
                    "EXP-BIE-2026-001",
                    "Plan Anual de Salud Ocupacional",
                    "Documentación normativa, cronograma de exámenes médicos ocupacionales y actas del Comité SST 2026",
                    ConfidentialityLevel.INTERNAL
            );
        }

        if (opsDept != null) {
            DocumentSeries serOps01 = ensureSeries(
                    opsDept.getDepartmentId(),
                    "SER-OPS-01",
                    "Expedientes Operativos y Proyectos Sociales",
                    "Informes técnicos de ejecución de proyectos, convenios de campo y entregables operativos",
                    "ADMINISTRATIVO",
                    10
            );
            ensureExpedient(
                    serOps01,
                    "EXP-OPS-2026-001",
                    "Ejecución Operativa Programas Sociales 2026",
                    "Informes de avance técnico y sustento documental de intervenciones operativas",
                    ConfidentialityLevel.INTERNAL
            );
        }

        if (rootDept != null) {
            DocumentSeries serDir01 = ensureSeries(
                    rootDept.getDepartmentId(),
                    "SER-DIR-01",
                    "Resoluciones Directorales y Convenios Marco",
                    "Actas de directorio, resoluciones ejecutivas y convenios interinstitucionales de alta dirección",
                    "LEGAL / HISTÓRICO",
                    20
            );
            ensureExpedient(
                    serDir01,
                    "EXP-DIR-2026-001",
                    "Convenios Interinstitucionales y Actas de Directorio",
                    "Instrumentos normativos y acuerdos estratégicos suscritos por la Dirección Ejecutiva",
                    ConfidentialityLevel.RESTRICTED
            );
        }
    }

    private DocumentSeries ensureSeries(
            Integer departmentId,
            String seriesCode,
            String name,
            String description,
            String documentaryValue,
            Integer retentionYears
    ) {
        return documentSeriesRepository.findBySeriesCode(seriesCode)
                .orElseGet(() -> documentSeriesCommandService.handle(
                        new CreateSeriesCommand(
                                departmentId,
                                seriesCode,
                                name,
                                description,
                                documentaryValue,
                                retentionYears
                        )
                ).orElseThrow());
    }

    private void ensureExpedient(
            DocumentSeries series,
            String code,
            String title,
            String description,
            ConfidentialityLevel confidentialityLevel
    ) {
        if (series == null || expedientRepository.existsByCode(code)) {
            return;
        }
        expedientCommandService.handle(
                new CreateExpedientCommand(
                        series.getDocumentSeriesId(),
                        code,
                        title,
                        description,
                        confidentialityLevel
                )
        );
        log.info("[DocumentManagementSeeder] Seeded initial Expedient: {} ({}) under series {}",
                code, title, series.getSeriesCode());
    }
}

package org.com.platform.chaska.users.infrastructure.seeding;

import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.users.domain.model.commands.CreateDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateOrganizationCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.domain.model.entities.Organization;
import org.com.platform.chaska.users.domain.repositories.DepartmentRepository;
import org.com.platform.chaska.users.domain.repositories.OrganizationRepository;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * Idempotently seeds baseline institutional Organization and hierarchical Department units
 * upon application startup so test and initial production environments have ready-to-use organizational structures.
 */
@Slf4j
@Component
@Order(1)
public class UsersOrganizationSeeder implements ApplicationRunner {

    public static final String DEFAULT_ORGANIZATION_NAME = "Chasca Institutional NGO";
    public static final String ROOT_DEPARTMENT_NAME = "General Administration";
    public static final String HR_DEPARTMENT_NAME = "Human Resources";
    public static final String HR_TALENT_UNIT_NAME = "Talent & Onboarding";
    public static final String HR_WELFARE_UNIT_NAME = "Staff Welfare & Contracts";
    public static final String OPERATIONS_DEPARTMENT_NAME = "Document Operations";
    public static final String IT_SECURITY_DEPARTMENT_NAME = "Information Security & IT";

    private final OrganizationRepository organizationRepository;
    private final DepartmentRepository departmentRepository;

    public UsersOrganizationSeeder(
            OrganizationRepository organizationRepository,
            DepartmentRepository departmentRepository
    ) {
        this.organizationRepository = organizationRepository;
        this.departmentRepository = departmentRepository;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        seedDefaultOrganization();
        seedDefaultDepartments();
    }

    public void seedDefaultOrganization() {
        if (!organizationRepository.existsByName(DEFAULT_ORGANIZATION_NAME)) {
            Organization defaultOrganization = Organization.constructEntityFromCommand(
                    new CreateOrganizationCommand(DEFAULT_ORGANIZATION_NAME)
            );
            organizationRepository.save(defaultOrganization);
            log.info("[UsersOrganizationSeeder] Seeded default organization: {}", DEFAULT_ORGANIZATION_NAME);
        }
    }

    public void seedDefaultDepartments() {
        Department rootDepartment = ensureDepartment(ROOT_DEPARTMENT_NAME, null);

        Department hrDepartment = ensureDepartment(HR_DEPARTMENT_NAME, rootDepartment);
        ensureDepartment(OPERATIONS_DEPARTMENT_NAME, rootDepartment);
        ensureDepartment(IT_SECURITY_DEPARTMENT_NAME, rootDepartment);

        List<String> hrSubUnits = List.of(
                HR_TALENT_UNIT_NAME,
                HR_WELFARE_UNIT_NAME
        );
        for (String unitName : hrSubUnits) {
            ensureDepartment(unitName, hrDepartment);
        }
    }

    private Department ensureDepartment(String name, Department parentDepartment) {
        Department department = departmentRepository.findByName(name)
                .orElseGet(() -> {
                    Integer parentId = parentDepartment != null ? parentDepartment.getDepartmentId() : null;
                    Department created = Department.constructEntityFromCommand(
                            new CreateDepartmentCommand(name, parentId),
                            parentDepartment
                    );
                    Department saved = departmentRepository.save(created);
                    if (parentDepartment != null) {
                        parentDepartment.addSubDepartment(saved);
                    }
                    log.info("[UsersOrganizationSeeder] Seeded department: {} (ID={}, ParentID={})",
                            saved.getName(), saved.getDepartmentId(), parentId);
                    return saved;
                });
        if (parentDepartment != null) {
            parentDepartment.addSubDepartment(department);
        }
        return department;
    }
}


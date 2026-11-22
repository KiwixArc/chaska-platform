package org.com.platform.chaska.audittrail.infrastructure.persistence.jpa.migrations;

import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.Statement;
import java.util.Locale;

/**
 * Installs database-level append-only triggers (BEFORE UPDATE / BEFORE DELETE) on {@code immutable_audit_logs}
 * for MySQL/MariaDB deployments and backfills forensic metadata on pre-existing rows before locking updates.
 */
@Slf4j
@Component
@Order(1)
public class AuditTrailSchemaHardeningRunner implements ApplicationRunner {

    private final DataSource dataSource;

    public AuditTrailSchemaHardeningRunner(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection connection = dataSource.getConnection()) {
            DatabaseMetaData metaData = connection.getMetaData();
            String productName = metaData != null && metaData.getDatabaseProductName() != null
                    ? metaData.getDatabaseProductName().toLowerCase(Locale.ROOT)
                    : "";
            if (!productName.contains("mysql") && !productName.contains("mariadb")) {
                return;
            }

            try (Statement stmt = connection.createStatement()) {
                stmt.execute("DROP TRIGGER IF EXISTS trg_immutable_audit_logs_no_update");
                stmt.execute("DROP TRIGGER IF EXISTS trg_immutable_audit_logs_no_delete");

                int uuidsBackfilled = stmt.executeUpdate(
                        "UPDATE immutable_audit_logs SET event_uuid = UUID() WHERE event_uuid IS NULL"
                );
                int outcomesBackfilled = stmt.executeUpdate(
                        "UPDATE immutable_audit_logs SET outcome = 'SUCCESS' WHERE outcome IS NULL"
                );
                int rolesBackfilled = stmt.executeUpdate(
                        "UPDATE immutable_audit_logs SET actor_roles = 'LEGACY_RECORD' WHERE actor_roles IS NULL"
                );

                stmt.execute("""
                        CREATE TRIGGER trg_immutable_audit_logs_no_update
                        BEFORE UPDATE ON immutable_audit_logs
                        FOR EACH ROW
                        SIGNAL SQLSTATE '45000'
                        SET MESSAGE_TEXT = 'FORENSIC_VIOLATION: immutable_audit_logs is strictly append-only (UPDATE prohibited)'
                        """);

                stmt.execute("""
                        CREATE TRIGGER trg_immutable_audit_logs_no_delete
                        BEFORE DELETE ON immutable_audit_logs
                        FOR EACH ROW
                        SIGNAL SQLSTATE '45000'
                        SET MESSAGE_TEXT = 'FORENSIC_VIOLATION: immutable_audit_logs is strictly append-only (DELETE prohibited)'
                        """);

                log.info(
                        "[AuditTrailSchemaHardeningRunner] Enforced MySQL append-only triggers on immutable_audit_logs (backfilled uuids={}, outcomes={}, roles={}).",
                        uuidsBackfilled, outcomesBackfilled, rolesBackfilled
                );
            }
        } catch (Exception ex) {
            log.warn("[AuditTrailSchemaHardeningRunner] Unable to apply MySQL append-only triggers: {}", ex.getMessage());
        }
    }
}

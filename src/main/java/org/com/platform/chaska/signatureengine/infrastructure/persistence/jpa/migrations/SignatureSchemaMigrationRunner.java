package org.com.platform.chaska.signatureengine.infrastructure.persistence.jpa.migrations;

import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Locale;

/**
 * Idempotent startup schema safeguard ensuring pre-existing MySQL databases created
 * when {@code signature_slots.assigned_user_id} was {@code NOT NULL} are migrated
 * cleanly to accept role-based unassigned signature slots ({@code NULL}).
 */
@Slf4j
@Component
@Order(0)
public class SignatureSchemaMigrationRunner implements ApplicationRunner {

    private final DataSource dataSource;

    public SignatureSchemaMigrationRunner(DataSource dataSource) {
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

            boolean needsAlter = false;
            String checkQuery = """
                    SELECT IS_NULLABLE
                    FROM INFORMATION_SCHEMA.COLUMNS
                    WHERE TABLE_SCHEMA = DATABASE()
                      AND TABLE_NAME = 'signature_slots'
                      AND COLUMN_NAME = 'assigned_user_id'
                    """;
            try (PreparedStatement ps = connection.prepareStatement(checkQuery);
                 ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    String nullable = rs.getString("IS_NULLABLE");
                    needsAlter = "NO".equalsIgnoreCase(nullable);
                }
            }

            if (needsAlter) {
                try (Statement stmt = connection.createStatement()) {
                    stmt.execute("ALTER TABLE signature_slots MODIFY COLUMN assigned_user_id CHAR(36) NULL");
                    log.info("[SignatureSchemaMigrationRunner] Migrated signature_slots.assigned_user_id to CHAR(36) NULL.");
                }
            }
        } catch (Exception ex) {
            log.warn("[SignatureSchemaMigrationRunner] Non-fatal error checking/migrating signature_slots schema: {}", ex.getMessage());
        }
    }
}

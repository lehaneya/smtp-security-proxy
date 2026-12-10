package com.smtpproxy.management.multitenancy;

import com.smtpproxy.common.tenant.TenantIds;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

@Service
public class TenantSchemaService {

    private static final Logger log = LoggerFactory.getLogger(TenantSchemaService.class);
    public static final String TENANT_MIGRATION_LOCATION = "classpath:db/migration/tenant";

    private final DataSource dataSource;

    public TenantSchemaService(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    public void createSchema(String customerId) {
        String schema = TenantIds.schemaName(customerId);
        try (Connection conn = dataSource.getConnection(); Statement st = conn.createStatement()) {
            st.execute("CREATE SCHEMA IF NOT EXISTS \"" + schema + "\"");
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to create schema " + schema, e);
        }
        Flyway.configure()
                .dataSource(dataSource)
                .schemas(schema)
                .defaultSchema(schema)
                .locations(TENANT_MIGRATION_LOCATION)
                .baselineOnMigrate(true)
                .load()
                .migrate();
        log.info("provisioned tenant schema={} for customer={}", schema, customerId);
    }

    public void dropSchema(String customerId) {
        String schema = TenantIds.schemaName(customerId);
        try (Connection conn = dataSource.getConnection(); Statement st = conn.createStatement()) {
            st.execute("DROP SCHEMA IF EXISTS \"" + schema + "\" CASCADE");
            log.info("dropped tenant schema={} for customer={}", schema, customerId);
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to drop schema " + schema, e);
        }
    }

    public boolean schemaExists(String customerId) {
        String schema = TenantIds.schemaName(customerId);
        try (Connection conn = dataSource.getConnection();
                var ps = conn.prepareStatement(
                        "SELECT 1 FROM information_schema.schemata WHERE schema_name = ?")) {
            ps.setString(1, schema);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to check schema " + schema, e);
        }
    }

    public List<String> listExistingTenantSchemas() {
        List<String> result = new ArrayList<>();
        String sql = "SELECT schema_name FROM information_schema.schemata "
                + "WHERE schema_name LIKE '" + TenantIds.SCHEMA_PREFIX + "%' "
                + "ORDER BY schema_name";
        try (Connection conn = dataSource.getConnection();
                Statement st = conn.createStatement();
                ResultSet rs = st.executeQuery(sql)) {
            while (rs.next()) {
                result.add(rs.getString(1));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to list tenant schemas", e);
        }
        return result;
    }
}

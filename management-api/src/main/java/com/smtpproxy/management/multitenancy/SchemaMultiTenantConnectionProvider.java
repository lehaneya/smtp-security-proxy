package com.smtpproxy.management.multitenancy;

import com.smtpproxy.common.tenant.TenantIds;
import java.sql.Connection;
import java.sql.SQLException;
import javax.sql.DataSource;
import org.hibernate.engine.jdbc.connections.spi.MultiTenantConnectionProvider;

public class SchemaMultiTenantConnectionProvider implements MultiTenantConnectionProvider<String> {

    private static final String DEFAULT_SCHEMA = "public";
    private final DataSource dataSource;

    public SchemaMultiTenantConnectionProvider(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public Connection getAnyConnection() throws SQLException {
        return dataSource.getConnection();
    }

    @Override
    public void releaseAnyConnection(Connection connection) throws SQLException {
        connection.close();
    }

    @Override
    public Connection getConnection(String tenantIdentifier) throws SQLException {
        Connection conn = dataSource.getConnection();
        String schema = resolveSchema(tenantIdentifier);
        conn.setSchema(schema);
        return conn;
    }

    @Override
    public void releaseConnection(String tenantIdentifier, Connection connection) throws SQLException {
        try {
            connection.setSchema(DEFAULT_SCHEMA);
        } finally {
            connection.close();
        }
    }

    @Override
    public boolean supportsAggressiveRelease() {
        return false;
    }

    @Override
    public boolean isUnwrappableAs(@SuppressWarnings("rawtypes") Class unwrapType) {
        return false;
    }

    @Override
    public <T> T unwrap(Class<T> unwrapType) {
        return null;
    }

    private static String resolveSchema(String tenantIdentifier) {
        if (tenantIdentifier == null || tenantIdentifier.isBlank() || DEFAULT_SCHEMA.equals(tenantIdentifier)) {
            return DEFAULT_SCHEMA;
        }
        if (tenantIdentifier.startsWith(TenantIds.SCHEMA_PREFIX)) {
            return tenantIdentifier;
        }
        return TenantIds.schemaName(tenantIdentifier);
    }
}

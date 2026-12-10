package com.smtpproxy.management.multitenancy;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Logger;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

class SchemaMultiTenantConnectionProviderTest {

    static class RecordingConnection implements Connection {
        final List<String> schemaSets = new ArrayList<>();
        boolean closed = false;

        @Override public void setSchema(String schema) { schemaSets.add(schema); }
        @Override public void close() { closed = true; }

        @Override public java.sql.Statement createStatement() { return null; }
        @Override public java.sql.PreparedStatement prepareStatement(String sql) { return null; }
        @Override public java.sql.CallableStatement prepareCall(String sql) { return null; }
        @Override public String nativeSQL(String sql) { return sql; }
        @Override public void setAutoCommit(boolean autoCommit) {}
        @Override public boolean getAutoCommit() { return true; }
        @Override public void commit() {}
        @Override public void rollback() {}
        @Override public boolean isClosed() { return closed; }
        @Override public java.sql.DatabaseMetaData getMetaData() { return null; }
        @Override public void setReadOnly(boolean readOnly) {}
        @Override public boolean isReadOnly() { return false; }
        @Override public void setCatalog(String catalog) {}
        @Override public String getCatalog() { return null; }
        @Override public void setTransactionIsolation(int level) {}
        @Override public int getTransactionIsolation() { return 0; }
        @Override public java.sql.SQLWarning getWarnings() { return null; }
        @Override public void clearWarnings() {}
        @Override public java.sql.Statement createStatement(int rs, int rc) { return null; }
        @Override public java.sql.PreparedStatement prepareStatement(String sql, int rs, int rc) { return null; }
        @Override public java.sql.CallableStatement prepareCall(String sql, int rs, int rc) { return null; }
        @Override public java.util.Map<String, Class<?>> getTypeMap() { return null; }
        @Override public void setTypeMap(java.util.Map<String, Class<?>> map) {}
        @Override public void setHoldability(int h) {}
        @Override public int getHoldability() { return 0; }
        @Override public java.sql.Savepoint setSavepoint() { return null; }
        @Override public java.sql.Savepoint setSavepoint(String n) { return null; }
        @Override public void rollback(java.sql.Savepoint sp) {}
        @Override public void releaseSavepoint(java.sql.Savepoint sp) {}
        @Override public java.sql.Statement createStatement(int rs, int rc, int rh) { return null; }
        @Override public java.sql.PreparedStatement prepareStatement(String sql, int rs, int rc, int rh) { return null; }
        @Override public java.sql.CallableStatement prepareCall(String sql, int rs, int rc, int rh) { return null; }
        @Override public java.sql.PreparedStatement prepareStatement(String sql, int autoGen) { return null; }
        @Override public java.sql.PreparedStatement prepareStatement(String sql, int[] cols) { return null; }
        @Override public java.sql.PreparedStatement prepareStatement(String sql, String[] cols) { return null; }
        @Override public java.sql.Clob createClob() { return null; }
        @Override public java.sql.Blob createBlob() { return null; }
        @Override public java.sql.NClob createNClob() { return null; }
        @Override public java.sql.SQLXML createSQLXML() { return null; }
        @Override public boolean isValid(int t) { return true; }
        @Override public void setClientInfo(String n, String v) {}
        @Override public void setClientInfo(java.util.Properties p) {}
        @Override public String getClientInfo(String n) { return null; }
        @Override public java.util.Properties getClientInfo() { return null; }
        @Override public java.sql.Array createArrayOf(String t, Object[] e) { return null; }
        @Override public java.sql.Struct createStruct(String t, Object[] a) { return null; }
        @Override public String getSchema() { return null; }
        @Override public void abort(java.util.concurrent.Executor e) {}
        @Override public void setNetworkTimeout(java.util.concurrent.Executor e, int ms) {}
        @Override public int getNetworkTimeout() { return 0; }
        @Override public <T> T unwrap(Class<T> i) { return null; }
        @Override public boolean isWrapperFor(Class<?> i) { return false; }
    }

    static class FakeDataSource implements DataSource {
        final RecordingConnection conn = new RecordingConnection();
        @Override public Connection getConnection() { return conn; }
        @Override public Connection getConnection(String u, String p) { return conn; }
        @Override public PrintWriter getLogWriter() { return null; }
        @Override public void setLogWriter(PrintWriter out) {}
        @Override public void setLoginTimeout(int seconds) {}
        @Override public int getLoginTimeout() { return 0; }
        @Override public Logger getParentLogger() throws SQLFeatureNotSupportedException { throw new SQLFeatureNotSupportedException(); }
        @Override public <T> T unwrap(Class<T> iface) { return null; }
        @Override public boolean isWrapperFor(Class<?> iface) { return false; }
    }

    @Test
    void getConnectionSetsTenantSchema() throws SQLException {
        FakeDataSource ds = new FakeDataSource();
        new SchemaMultiTenantConnectionProvider(ds).getConnection("acme");
        assertThat(ds.conn.schemaSets).containsExactly("tenant_acme");
    }

    @Test
    void getConnectionPreservesPrefixedSchemaName() throws SQLException {
        FakeDataSource ds = new FakeDataSource();
        new SchemaMultiTenantConnectionProvider(ds).getConnection("tenant_already_prefixed");
        assertThat(ds.conn.schemaSets).containsExactly("tenant_already_prefixed");
    }

    @Test
    void getConnectionDefaultsToPublicForBlankTenant() throws SQLException {
        FakeDataSource ds = new FakeDataSource();
        new SchemaMultiTenantConnectionProvider(ds).getConnection("public");
        assertThat(ds.conn.schemaSets).containsExactly("public");
    }

    @Test
    void releaseConnectionResetsSchemaThenCloses() throws SQLException {
        FakeDataSource ds = new FakeDataSource();
        SchemaMultiTenantConnectionProvider provider = new SchemaMultiTenantConnectionProvider(ds);
        provider.releaseConnection("acme", ds.conn);
        assertThat(ds.conn.schemaSets).containsExactly("public");
        assertThat(ds.conn.closed).isTrue();
    }
}

package com.smtpproxy.management.multitenancy;

import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class SharedFlywayMigrator {

    private static final Logger log = LoggerFactory.getLogger(SharedFlywayMigrator.class);
    public static final String SHARED_MIGRATION_LOCATION = "classpath:db/migration/shared";

    private final DataSource dataSource;

    public SharedFlywayMigrator(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    public void migrate() {
        Flyway flyway = Flyway.configure()
                .dataSource(dataSource)
                .schemas("public")
                .defaultSchema("public")
                .locations(SHARED_MIGRATION_LOCATION)
                .baselineOnMigrate(true)
                .load();
        var result = flyway.migrate();
        log.info("shared schema migrated: {} migration(s) applied", result.migrationsExecuted);
    }
}

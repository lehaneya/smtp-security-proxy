# syntax=docker/dockerfile:1.7

# Build natively on the runner; the jar is architecture-neutral, so only the
# runtime stage below is per-platform (no slow QEMU Maven builds for arm64).
FROM --platform=$BUILDPLATFORM eclipse-temurin:25-jdk-jammy AS build
WORKDIR /build

RUN apt-get update \
 && apt-get install -y --no-install-recommends maven \
 && rm -rf /var/lib/apt/lists/*

COPY pom.xml ./
COPY common common
COPY policy-engine policy-engine
COPY scan-pipeline scan-pipeline
COPY smtp-proxy smtp-proxy
COPY management-api/pom.xml management-api/pom.xml
COPY quarantine-service/pom.xml quarantine-service/pom.xml
COPY ai-gateway/pom.xml ai-gateway/pom.xml

RUN --mount=type=cache,target=/root/.m2 \
    mvn -q -pl smtp-proxy -am package -DskipTests

FROM eclipse-temurin:25-jre-jammy AS runtime

RUN groupadd --system --gid 1000 smtp \
 && useradd  --system --uid 1000 --gid smtp --home-dir /app --shell /sbin/nologin smtp \
 && mkdir -p /app /var/spool/smtp-proxy /var/lib/smtp-proxy \
 && chown -R smtp:smtp /app /var/spool/smtp-proxy /var/lib/smtp-proxy

WORKDIR /app
COPY --from=build /build/smtp-proxy/target/smtp-proxy-*.jar /app/smtp-proxy.jar

USER smtp:smtp

ENV JAVA_OPTS="" \
    SMTP_HOSTNAME="smtp-proxy" \
    SMTP_PORT="25" \
    SMTP_SUBMISSION_PORT="587" \
    SMTP_TEMP_DIR="/var/spool/smtp-proxy" \
    SMTP_QUARANTINE_DIR="/var/lib/smtp-proxy/quarantine" \
    SMTP_METRICS_PORT="8080"

EXPOSE 25 587 8080

ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/smtp-proxy.jar"]

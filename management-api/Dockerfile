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
COPY management-api management-api
COPY scan-pipeline/pom.xml scan-pipeline/pom.xml
COPY smtp-proxy/pom.xml smtp-proxy/pom.xml
COPY quarantine-service/pom.xml quarantine-service/pom.xml
COPY ai-gateway/pom.xml ai-gateway/pom.xml

RUN --mount=type=cache,target=/root/.m2 \
    mvn -q -pl management-api -am package -DskipTests

FROM eclipse-temurin:25-jre-jammy AS runtime

RUN groupadd --system --gid 1000 mgmt \
 && useradd  --system --uid 1000 --gid mgmt --home-dir /app --shell /sbin/nologin mgmt \
 && mkdir -p /app \
 && chown -R mgmt:mgmt /app

WORKDIR /app
COPY --from=build /build/management-api/target/management-api-*.jar /app/management-api.jar

USER mgmt:mgmt

ENV JAVA_OPTS="" \
    SERVER_PORT="8080"

EXPOSE 8080

ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/management-api.jar"]

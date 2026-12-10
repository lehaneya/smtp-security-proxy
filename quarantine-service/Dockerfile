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
COPY quarantine-service quarantine-service
COPY policy-engine policy-engine
COPY scan-pipeline/pom.xml scan-pipeline/pom.xml
COPY smtp-proxy/pom.xml smtp-proxy/pom.xml
COPY management-api/pom.xml management-api/pom.xml
COPY ai-gateway/pom.xml ai-gateway/pom.xml

RUN --mount=type=cache,target=/root/.m2 \
    mvn -q -pl quarantine-service -am package -DskipTests

FROM eclipse-temurin:25-jre-jammy AS runtime

RUN groupadd --system --gid 1000 quar \
 && useradd  --system --uid 1000 --gid quar --home-dir /app --shell /sbin/nologin quar \
 && mkdir -p /app \
 && chown -R quar:quar /app

WORKDIR /app
COPY --from=build /build/quarantine-service/target/quarantine-service-*.jar /app/quarantine-service.jar

USER quar:quar

ENV JAVA_OPTS="" \
    SERVER_PORT="8081"

EXPOSE 8081

ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/quarantine-service.jar"]

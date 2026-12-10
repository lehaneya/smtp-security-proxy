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
COPY ai-gateway ai-gateway
COPY policy-engine/pom.xml policy-engine/pom.xml
COPY scan-pipeline/pom.xml scan-pipeline/pom.xml
COPY smtp-proxy/pom.xml smtp-proxy/pom.xml
COPY management-api/pom.xml management-api/pom.xml
COPY quarantine-service/pom.xml quarantine-service/pom.xml

RUN --mount=type=cache,target=/root/.m2 \
    mvn -q -pl ai-gateway -am package -DskipTests

FROM eclipse-temurin:25-jre-jammy AS runtime

RUN groupadd --system --gid 1000 aigw \
 && useradd  --system --uid 1000 --gid aigw --home-dir /app --shell /sbin/nologin aigw \
 && mkdir -p /app \
 && chown -R aigw:aigw /app

WORKDIR /app
COPY --from=build /build/ai-gateway/target/ai-gateway-*.jar /app/ai-gateway.jar

# Numeric, so Kubernetes runAsNonRoot can verify it without the image's passwd file.
USER 1000:1000

ENV JAVA_OPTS="" \
    SERVER_PORT="8443"

EXPOSE 8443

ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/ai-gateway.jar"]

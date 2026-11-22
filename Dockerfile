# syntax=docker/dockerfile:1

FROM eclipse-temurin:21-jdk-jammy AS builder
WORKDIR /build

COPY .mvn/ .mvn/
COPY mvnw pom.xml ./
RUN sed -i 's/\r$//' mvnw && chmod +x mvnw && ./mvnw -B dependency:go-offline

COPY src/ src/
ARG SKIP_TESTS=true
RUN ./mvnw -B clean package -DskipTests=${SKIP_TESTS}

FROM eclipse-temurin:21-jre-jammy AS runtime
WORKDIR /app

# fontconfig + DejaVu fonts are required by Apache PDFBox / Java 2D stamp rendering
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl fontconfig fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 1001 chaska \
    && useradd --system --uid 1001 --gid 1001 --home-dir /app --shell /sbin/nologin chaska \
    && mkdir -p /app/.context/audit-anchors \
    && chown -R chaska:chaska /app

COPY --from=builder --chown=chaska:chaska /build/target/*.jar /app/app.jar

USER chaska
EXPOSE 8080

ENV SERVER_PORT=8080
ENV JAVA_OPTS="-XX:+UseContainerSupport -XX:MaxRAMPercentage=75.0 -Djava.awt.headless=true -Djava.security.egd=file:/dev/./urandom"

HEALTHCHECK --interval=20s --timeout=5s --start-period=60s --retries=5 \
    CMD curl -fsS "http://127.0.0.1:${SERVER_PORT:-8080}/api/v1/health" >/dev/null || exit 1

ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -Dserver.port=${SERVER_PORT:-8080} -jar /app/app.jar"]

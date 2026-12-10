# Stage 1
FROM docker.io/gradle:9.9.3-jdk25 AS temp_build
ARG SKIP_TESTS=false
# Audit starter (DT-002 AD-12), build stage only, never in the final image. ENABLE_AUDIT empty: build.gradle
# decides (full mode with credentials, public without). ENABLE_AUDIT=true requires GITHUB_ACTOR and GITHUB_TOKEN
# (read:packages) and fails without them; false forces the public mode, with the no-op audit trail.
ARG ENABLE_AUDIT=
ARG GITHUB_ACTOR=
ARG GITHUB_TOKEN=
WORKDIR /home/gradle/src
# Copy the project files
COPY build.gradle settings.gradle /home/gradle/src/
COPY src /home/gradle/src/src
COPY gradle /home/gradle/src/gradle
COPY config /home/gradle/src/config
# Build the project
RUN AUDIT_MODE=""; \
  if [ -n "$ENABLE_AUDIT" ]; then AUDIT_MODE="-PenableAudit=$ENABLE_AUDIT"; fi; \
  if [ "$SKIP_TESTS" = "true" ]; then \
    gradle build --no-daemon $AUDIT_MODE -x test -x auditTest; \
  else \
    gradle build --no-daemon $AUDIT_MODE; \
  fi

# Stage 2
FROM eclipse-temurin:25-jre-alpine
RUN addgroup -S nonroot \
    && adduser -S nonroot -G nonroot

# ADOT Java Agent — activated via JAVA_TOOL_OPTIONS="-javaagent:/opt/aws-opentelemetry-agent.jar"
ARG ADOT_VERSION=2.11.2
ADD --chmod=444 \
    https://github.com/aws-observability/aws-otel-java-instrumentation/releases/download/v${ADOT_VERSION}/aws-opentelemetry-agent.jar \
    /opt/aws-opentelemetry-agent.jar

USER nonroot
WORKDIR /app
COPY --from=temp_build /home/gradle/src/build/libs/*.jar /app/wallet-ebw.jar
ENTRYPOINT ["java", "-jar", "/app/wallet-ebw.jar"]

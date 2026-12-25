FROM maven:3.9-eclipse-temurin-25 AS build
ARG MODULE
WORKDIR /workspace
COPY pom.xml ./
COPY zerotrust-common/pom.xml ./zerotrust-common/pom.xml
COPY api-gateway/pom.xml ./api-gateway/pom.xml
COPY protected-domain-service/pom.xml ./protected-domain-service/pom.xml
COPY identity-governance-service/pom.xml ./identity-governance-service/pom.xml
COPY audit-stream-service/pom.xml ./audit-stream-service/pom.xml
COPY risk-scoring-worker/pom.xml ./risk-scoring-worker/pom.xml
RUN mvn -B -pl "${MODULE}" -am dependency:go-offline
COPY zerotrust-common/src ./zerotrust-common/src
COPY api-gateway/src ./api-gateway/src
COPY protected-domain-service/src ./protected-domain-service/src
COPY identity-governance-service/src ./identity-governance-service/src
COPY audit-stream-service/src ./audit-stream-service/src
COPY risk-scoring-worker/src ./risk-scoring-worker/src
RUN mvn -B -pl "${MODULE}" -am package -DskipTests

FROM eclipse-temurin:25-jre
ARG MODULE
WORKDIR /app
COPY --from=build /workspace/${MODULE}/target/${MODULE}-1.0.0-SNAPSHOT.jar /app/service.jar
EXPOSE 8080
ENTRYPOINT ["java", "-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1", "-jar", "/app/service.jar"]

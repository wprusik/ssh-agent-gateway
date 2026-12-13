FROM maven:3.9-eclipse-temurin-25-noble AS build
WORKDIR /build
COPY pom.xml ./
COPY src/main ./src/main
RUN mvn -B -ntp -Dmaven.test.skip=true package

FROM eclipse-temurin:25-jre-noble
WORKDIR /app
RUN install -d -m 0700 -o 10001 -g 10001 /app/data
COPY --from=build /build/target/ssh-agent-gateway-*.jar /app/gateway.jar

ENV SERVER_ADDRESS=0.0.0.0 \
    GATEWAY_DATABASE=/app/data/gateway.sqlite

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "--enable-native-access=ALL-UNNAMED", "-jar", "/app/gateway.jar"]

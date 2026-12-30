# Heapcheck as an image. Build it from the jar the Maven build made:
#   ./mvnw -pl seclume-heapcheck -am package -DskipTests
#   cp seclume-heapcheck/target/seclume-heapcheck-*[0-9T].jar seclume-heapcheck/seclume-heapcheck.jar
#   docker build -t seclume-heapcheck seclume-heapcheck
# Run it without a network: it needs none, and the dump stays on this machine.
#   docker run --rm --network none -v "$PWD:/work" seclume-heapcheck --dump app.hprof --discover
# Pinned by digest (Dependabot moves it); the tag says which line it follows.
FROM eclipse-temurin:25-jre@sha256:daac5882d913911e9e6a8636545b89fa774963a97a2f18f57825d288246ff15a
COPY seclume-heapcheck.jar /opt/seclume/seclume-heapcheck.jar
WORKDIR /work
USER 65532:65532
ENTRYPOINT ["java", "-XX:-UsePerfData", "-XX:MaxRAMPercentage=75", "--enable-native-access=ALL-UNNAMED", \
            "-jar", "/opt/seclume/seclume-heapcheck.jar"]

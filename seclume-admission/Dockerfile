# The webhook and the sidecar it injects, in one image: both jars, Java 25.
#   deploy/build-image.sh <tag>   builds it from the jars the Maven build made.
# Pinned by digest (Dependabot moves it); the tag says which line it follows.
FROM eclipse-temurin:25-jre@sha256:daac5882d913911e9e6a8636545b89fa774963a97a2f18f57825d288246ff15a
COPY seclume-admission.jar seclume-heapcheck.jar /opt/seclume/
USER 65532:65532
ENTRYPOINT ["java", "-XX:-UsePerfData", "--enable-native-access=ALL-UNNAMED", \
            "-jar", "/opt/seclume/seclume-admission.jar"]

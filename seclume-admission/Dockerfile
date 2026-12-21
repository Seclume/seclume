# The webhook and the sidecar it injects, in one image: both jars, Java 25.
#   deploy/build-image.sh <tag>   builds it from the jars the Maven build made.
# Pinned by digest (Dependabot moves it); the tag says which line it follows.
FROM eclipse-temurin:25-jre@sha256:daac5882d913911e9e6a8636545b89fa774963a97a2f18f57825d288246ff15a
COPY seclume-admission.jar seclume-heapcheck.jar /opt/seclume/
USER 65532:65532
# The webhook sizes what it reads at once to its heap: three quarters of the
# container's memory limit. Should the heap run out all the same, the process
# ends and is restarted, rather than serving on with threads that died.
# (The sidecar has a command of its own and is not started from here.)
ENTRYPOINT ["java", "-XX:-UsePerfData", "-XX:MaxRAMPercentage=75", \
            "-XX:+ExitOnOutOfMemoryError", "--enable-native-access=ALL-UNNAMED", \
            "-jar", "/opt/seclume/seclume-admission.jar"]

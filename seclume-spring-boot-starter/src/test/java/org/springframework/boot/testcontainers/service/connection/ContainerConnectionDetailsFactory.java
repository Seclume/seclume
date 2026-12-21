package org.springframework.boot.testcontainers.service.connection;

/**
 * Stands in for Spring Boot's class of the same name, which is not on this
 * module's class path: the connection details a Testcontainers service
 * connection hands over extend its nested {@code ContainerConnectionDetails}.
 */
public abstract class ContainerConnectionDetailsFactory {

    private ContainerConnectionDetailsFactory() {
    }

    /** The base of every container's connection details. */
    public abstract static class ContainerConnectionDetails {
    }
}

package space.seclume.spring;

/**
 * The seclume URL a {@code JdbcConnectionDetails} became, and whether it came
 * from a container - which is what may relax its TLS - for the weakened
 * settings named at start.
 *
 * @param url       the data source's URL in seclume's form
 * @param container whether Testcontainers or Docker Compose made the details
 */
record ConnectionDetailsUrl(String url, boolean container) {
}

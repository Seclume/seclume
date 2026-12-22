import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The process the crash job kills, and the client of the server it kills.
 *
 * <p>Run with the source launcher and the drivers on the class path; every
 * line it prints is a state the job waits for. The password is never read
 * here - the URL names the file, and the driver reads it - except in
 * {@code leak} mode, the positive control, which holds it as a String on
 * purpose so that the scans have something to find.
 *
 * <pre>
 *   logins  URL               log in, run one query, close - for ever
 *   leak    URL FILE          the same, with the password as a String in the heap
 *   query   URL SQL SECONDS   run SQL that takes a while, again and again; when it
 *                             fails, say how, then connect until it works again
 * </pre>
 *
 * <p>A watchdog ends the process with status 3 when no call has returned for
 * {@code -Dcrash.hang=SECONDS} (default 90): a driver that waits for ever on a
 * server that is gone is the failure the job looks for, and a hung job would
 * only time out without saying which call it was.
 */
public final class CrashHarness {

    private static final AtomicLong lastProgress = new AtomicLong(System.nanoTime());
    private static final PrintStream OUT = System.out;
    /** Held, never used: what the positive control leaves in the heap. */
    @SuppressWarnings("unused")
    private static volatile String leaked;

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: logins URL | leak URL FILE | query URL SQL SECONDS");
            System.exit(2);
        }
        watchdog(Long.getLong("crash.hang", 90));
        String url = args[1];
        switch (args[0]) {
            case "logins" -> logins(url);
            case "leak" -> {
                // The one place a password is read into a String - for the scans to find.
                leaked = new String(Files.readAllBytes(Path.of(args[2])), StandardCharsets.UTF_8).strip();
                logins(url);
            }
            case "query" -> query(url, args[2], Integer.parseInt(args[3]));
            default -> {
                System.err.println("unknown mode " + args[0]);
                System.exit(2);
            }
        }
    }

    /** Logins as fast as they go, so that a kill lands in one more often than not. */
    private static void logins(String url) {
        long n = 0;
        say("PID " + ProcessHandle.current().pid());
        while (true) {
            try (Connection c = DriverManager.getConnection(url);
                 Statement s = c.createStatement();
                 ResultSet r = s.executeQuery(probe(url))) {
                r.next();
                n++;
                progress();
                if (n == 1 || n % 25 == 0) {
                    say("LOGIN " + n);
                }
            } catch (SQLException e) {
                report("LOGIN-FAILED", e);
                reconnect(url);
            }
        }
    }

    /** A query in flight when the server goes; then the way back. */
    private static void query(String url, String sql, int seconds) {
        say("PID " + ProcessHandle.current().pid());
        while (true) {
            try (Connection c = DriverManager.getConnection(url);
                 Statement s = c.createStatement()) {
                progress();
                say("RUNNING");
                s.execute(sql);
                progress();
                say("DONE");
            } catch (SQLException e) {
                report("FAILED", e);
                reconnect(url);
                return;
            }
        }
    }

    /** Until a login and a query work again - the pool's view of recovery. */
    private static void reconnect(String url) {
        long started = System.nanoTime();
        while (true) {
            try (Connection c = DriverManager.getConnection(url);
                 Statement s = c.createStatement();
                 ResultSet r = s.executeQuery(probe(url))) {
                r.next();
                progress();
                say("RECONNECTED after " + (System.nanoTime() - started) / 1_000_000 + " ms");
                System.exit(0);
            } catch (SQLException e) {
                progress();                      // a refusal is an answer, not a hang
                sleep(1000);
            }
        }
    }

    private static String probe(String url) {
        return url.startsWith("jdbc:seclume:oracle:") ? "select 1 from dual" : "select 1";
    }

    /**
     * What a failure looked like: its class, SQLState and code, and its
     * message - which the job scans for the password afterwards, together
     * with everything else this process wrote.
     */
    private static void report(String what, SQLException e) {
        progress();
        say(what + " " + e.getClass().getName() + " state=" + e.getSQLState()
                + " code=" + e.getErrorCode());
        for (Throwable t = e; t != null; t = t.getCause()) {
            say("  message: " + t.getClass().getName() + ": " + t.getMessage());
        }
    }

    private static void watchdog(long seconds) {
        Thread.ofPlatform().daemon().name("crash-watchdog").start(() -> {
            while (true) {
                sleep(1000);
                long idle = (System.nanoTime() - lastProgress.get()) / 1_000_000_000L;
                if (idle > seconds) {
                    say("HANG no call returned for " + idle + " s");
                    Thread.getAllStackTraces().forEach((thread, stack) -> {
                        say("  thread " + thread.getName());
                        for (StackTraceElement frame : stack) {
                            say("    at " + frame);
                        }
                    });
                    Runtime.getRuntime().halt(3);
                }
            }
        });
    }

    private static void progress() {
        lastProgress.set(System.nanoTime());
    }

    private static synchronized void say(String line) {
        OUT.println(line);
        OUT.flush();
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}

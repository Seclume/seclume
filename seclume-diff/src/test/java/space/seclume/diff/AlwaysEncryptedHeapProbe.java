package space.seclume.diff;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Properties;

import space.seclume.tck.Heap;

/**
 * The process of {@link AlwaysEncryptedTest}'s heap tests: it logs in, reads
 * every encrypted column of every row, and writes a heap dump while the
 * connection is still open - with the column key unwrapped, its cell keys
 * derived and every cell decrypted. seclume's process writes an encrypted row
 * first, on a connection of its own.
 *
 * <p>Arguments: the URL, the dump to write, and for mssql-jdbc the file of the
 * login password. A process of its own, so that nothing the test itself holds
 * - it made the keys - is in the dump.
 */
public final class AlwaysEncryptedHeapProbe {

    private AlwaysEncryptedHeapProbe() {
    }

    public static void main(String[] arguments) throws Exception {
        String url = arguments[0];
        Path dump = Path.of(arguments[1]);
        Properties login = new Properties();
        if (arguments.length > 2) {
            login.setProperty("user", "sa");
            login.setProperty("password", Files.readString(Path.of(arguments[2])).trim());
        }
        if (arguments.length == 2) {
            // seclume: it encrypts as well - the keys that does it with must not be here either
            try (Connection connection = DriverManager.getConnection(url, login);
                 java.sql.PreparedStatement insert = connection.prepareStatement(
                         "insert into ae_w (id, nv, d, i) values (?, ?, ?, ?)")) {
                insert.setInt(1, 900);
                insert.setString(2, "written plain text");
                insert.setBigDecimal(3, new java.math.BigDecimal("7.5"));
                insert.setInt(4, 7);
                insert.executeUpdate();
            }
        }
        try (Connection connection = DriverManager.getConnection(url, login);
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("select * from ae_t order by id")) {
            int cells = 0;
            while (rows.next()) {
                for (int i = 1; i <= rows.getMetaData().getColumnCount(); i++) {
                    rows.getObject(i);
                    cells++;
                }
            }
            if (cells == 0) {
                throw new IllegalStateException("no rows");
            }
            Heap.collect();
            Heap.dump(dump);
            System.out.println("read " + cells + " cells, dumped");
        }
    }
}

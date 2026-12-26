package space.seclume.logging;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import space.seclume.crypto.HashAlgorithm;
import space.seclume.crypto.Hmac;
import space.seclume.internal.Entropy;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretScope;

/**
 * Finds the application's own secrets in text bound for a log and masks them -
 * {@code [redacted:<label>]} - <b>without holding any of them</b>.
 *
 * <p>A log line that carries a password has already put it on the heap; what
 * is left to prevent is the line reaching a file, a collector, a ticket. To
 * look for a secret one would normally keep it - a {@code String} in a
 * filter's configuration, on the heap for good. Here each secret is read once
 * ({@link SecretScope}, native memory) and kept as two numbers: a rolling
 * fingerprint of its characters and an HMAC-SHA-256 tag, both keyed with 32
 * random bytes that live in locked native memory. The fingerprints and what
 * they are computed with live there too: whoever has a fingerprint and its
 * multiplier can test guesses against it. On the heap are the tags, which say
 * nothing without the key, and how long each form is - a heap dump of the
 * process finds no secret and no hash to guess against - and the secret's own
 * memory is wiped the moment both are made.
 *
 * <p>A text is scanned with the fingerprint, rolled over every window as long
 * as a secret; a window that matches is confirmed by its tag. The secret is
 * looked for as itself and in the forms it takes on its way into a log line:
 * <ul>
 *   <li>its Base64, standard and URL-safe, padded or not - and inside a longer
 *       Base64 text, at any of the three places a byte can start, which is
 *       how a password stands in {@code Authorization: Basic
 *       base64(user:password)} whatever the user; the one or two characters
 *       at its edges that it shares with its neighbours stay;</li>
 *   <li>percent-encoded, as in a URL or a form ({@code p%40ss}, and
 *       {@code URLEncoder}'s {@code +} for a blank), with the hex digits in
 *       upper or in lower case;</li>
 *   <li>JSON-escaped ({@code \"} and {@code \\}, line breaks and tabs);</li>
 *   <li>with XML's and HTML's character references ({@code &amp;}, {@code &lt;},
 *       {@code &#39;}, {@code &#x2F;}), as an XML formatter or layout writes it.</li>
 * </ul>
 * Secrets shorter than
 * {@value #SHORTEST} characters are not looked for: they would mask ordinary
 * words.
 *
 * <p>Before a checkpoint (CRaC, SnapStart) the key and every fingerprint and
 * tag are wiped: with the key in the image, each tag would be a way to test
 * guesses at a password offline. The next line masked after the restore makes
 * a new key and reads the secrets again - waiting, as every secret in the
 * process does, while a checkpoint holds them back.
 *
 * <p>{@link #refresh()} reads the secrets again - after a rotation - and
 * replaces what was kept. {@link #install} makes one masker the one the
 * Logback converters use. The providers stay the caller's.
 */
public final class SecretMasker implements AutoCloseable {

    /** The fewest characters a secret has to have to be looked for. */
    public static final int SHORTEST = 6;

    private static final System.Logger LOG = System.getLogger(SecretMasker.class.getName());
    private static final String HEX = "0123456789ABCDEF";
    private static final String BASE64 =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    private static volatile SecretMasker installed;

    /**
     * One form a secret takes in text: its length in chars, fingerprint and tag. The
     * fingerprint is covered with a number only the key gives - {@link #cover} - since this
     * record is on the heap.
     */
    private record Form(String label, int length, long covered, byte[] tag) {
    }

    /**
     * The forms as a line is scanned for them: one pass per length, longest
     * first, and at each window only the forms of that length - a line costs
     * its length times the number of lengths, not times the number of forms
     * again.
     *
     * @param forms   longest first
     * @param numbers in native memory, eight bytes each: the fingerprints' multiplier, of the
     *                key they were made with; that to the power of each length less one; and
     *                the fingerprint of each form. Null where there are no forms
     * @param lengths the distinct lengths, longest first
     * @param first   where in {@code forms} each length's forms begin; one more at the end
     */
    private record Index(List<Form> forms, SecretScope numbers, int[] lengths, int[] first) {
        static final Index EMPTY = new Index(List.of(), null, new int[0], new int[1]);
        /**
         * Wiped for a checkpoint: no forms, as {@link #EMPTY}, but not "no
         * secrets" - a line that finds it is withheld until they are read again.
         * Compared by identity.
         */
        static final Index FORGOTTEN = new Index(List.of(), null, new int[0], new int[1]);

        void close() {
            if (numbers != null) {
                numbers.close();
            }
        }

        /** The power for the length at {@code l}. */
        static long powerAt(int l) {
            return Long.BYTES * (1L + l);
        }

        /** The fingerprint of the form at {@code f}. */
        long fingerprintAt(int f) {
            return Long.BYTES * (1L + lengths.length + f);
        }

        /** @param cover gives the number each form's fingerprint is covered with */
        static Index of(List<Form> sorted, long base,
                        java.util.function.ToLongFunction<Form> cover) {
            List<Form> forms = List.copyOf(sorted);
            if (forms.isEmpty()) {
                return new Index(forms, null, new int[0], new int[1]);
            }
            int distinct = 0;
            for (int i = 0; i < forms.size(); i++) {
                if (i == 0 || forms.get(i).length() != forms.get(i - 1).length()) {
                    distinct++;
                }
            }
            int[] lengths = new int[distinct];
            int[] first = new int[distinct + 1];
            Index index = new Index(forms, scope(
                    Long.BYTES * (1 + distinct + forms.size())), lengths, first);
            MemorySegment numbers = index.numbers().segment();
            numbers.set(ValueLayout.JAVA_LONG_UNALIGNED, 0, base);
            int at = -1;
            for (int i = 0; i < forms.size(); i++) {
                int length = forms.get(i).length();
                if (i == 0 || length != forms.get(i - 1).length()) {
                    at++;
                    lengths[at] = length;
                    first[at] = i;
                    long power = 1;
                    for (int k = 1; k < length; k++) {
                        power *= base;
                    }
                    numbers.set(ValueLayout.JAVA_LONG_UNALIGNED, powerAt(at), power);
                }
                numbers.set(ValueLayout.JAVA_LONG_UNALIGNED, index.fingerprintAt(i),
                        forms.get(i).covered() ^ cover.applyAsLong(forms.get(i)));
            }
            first[distinct] = forms.size();
            return index;
        }
    }

    private final java.util.function.Supplier<Map<String, SecretProvider>> providers;
    private volatile SecretScope key;
    private volatile Index index = Index.EMPTY;
    private volatile boolean closed;
    /**
     * Taken for writing by everything that closes or replaces the key - a
     * wipe, the new key of a restore, close. A line is masked under an
     * optimistic read of it: a scan that a wipe overtook - one that met the
     * closed key, or that fingerprinted with a key the index was not made
     * with - is not trusted, and the line is masked again or withheld.
     * Optimistic, so that a line costs no write to a shared counter and a
     * checkpoint does not wait for the lines being logged.
     */
    private final java.util.concurrent.locks.StampedLock wiping =
            new java.util.concurrent.locks.StampedLock();
    /**
     * Counts the wipes: a reading after a restore that a later wipe overtook
     * publishes nothing. Guarded by the masker's lock.
     */
    private long generation;
    /** The forms by label, kept for a refresh whose provider fails. */
    private Map<String, List<Form>> byLabel = new LinkedHashMap<>();
    /** The forms a label had before its last rotation - looked for until the next refresh. */
    private final Map<String, List<Form>> retiring = new LinkedHashMap<>();

    private static boolean sameForms(List<Form> a, List<Form> b) {
        if (a.size() != b.size()) {
            return false;
        }
        for (int i = 0; i < a.size(); i++) {
            if (!a.get(i).label().equals(b.get(i).label())
                    || !java.util.Arrays.equals(a.get(i).tag(), b.get(i).tag())) {
                return false;
            }
        }
        return true;
    }
    /** A secret could not be read and nothing earlier is kept for it - retry soon. */
    private volatile boolean incomplete;

    /** Whether every secret is looked for; false asks the scheduler to retry early. */
    public boolean complete() {
        return !incomplete;
    }

    /**
     * @param providers the secrets to look for, by the label a masked one is
     *                  shown with; read now and on {@link #refresh()}. They stay
     *                  the caller's to close.
     */
    public SecretMasker(Map<String, SecretProvider> providers) {
        this(fixed(providers));
    }

    private static java.util.function.Supplier<Map<String, SecretProvider>> fixed(
            Map<String, SecretProvider> providers) {
        Map<String, SecretProvider> copy = new LinkedHashMap<>(providers);
        return () -> copy;
    }

    /**
     * @param providers asked at each {@link #refresh()} for the secrets to look
     *                  for - so that a data source made later is looked for from
     *                  the next refresh on
     */
    public SecretMasker(java.util.function.Supplier<Map<String, SecretProvider>> providers) {
        this.providers = providers;
        this.key = newKey();
        refresh();
        space.seclume.internal.Checkpoint.register(this, SecretMasker::forget);
    }

    /**
     * Secret memory that a wipe zeroes and the garbage collector gives back, once no line that
     * is being masked reads it any more. To close a shared arena under a thread that reads it
     * sets that thread's interrupt flag, in this JDK: a line of the application's log would
     * have ended the application's next wait.
     */
    private static SecretScope scope(int size) {
        return SecretScope.in(Arena.ofAuto(), size);
    }

    private static SecretScope newKey() {
        SecretScope fresh = scope(32);
        Entropy.fill(fresh.segment(), 0, 32);
        fresh.length(32);
        return fresh;
    }

    /**
     * Wipes the key and every form - before a checkpoint. Again on every wipe:
     * one that lands while the secrets are read after a restore wipes the new
     * key and what was read with it, and that reading publishes nothing.
     */
    private synchronized void forget() {
        if (closed) {
            return;
        }
        long stamp = wiping.writeLock();
        try {
            generation++;
            index.close();
            index = Index.FORGOTTEN;
            byLabel = new LinkedHashMap<>();
            retiring.clear();
            restoring = null;
            key.close();
        } finally {
            wiping.unlockWrite(stamp);
        }
    }

    /** How long a line waits for the secrets to be read again after a restore. */
    static final long RESTORE_WAIT_MILLIS = 2000;

    /** What a line is written as that the masker cannot check yet. */
    static final String WITHHELD = "[seclume: line withheld - the secrets to mask it with are "
            + "still being read after a restore]";

    /** What a line is written as that a closed masker is asked to mask. */
    static final String CLOSED = "[seclume: line withheld - the masker that masks it was closed]";

    /** The reading started after a restore, until it is done. */
    private java.util.concurrent.CompletableFuture<Void> restoring;

    /**
     * After a restore: a new key, and the secrets read again - on a thread of
     * its own. It used to be the logging thread's, inside this lock: a vault
     * that took its time held every thread that logged.
     */
    private synchronized java.util.concurrent.CompletableFuture<Void> restore() {
        if (restoring != null) {
            return restoring;
        }
        if (index != Index.FORGOTTEN || closed) {
            return null;
        }
        long stamp = wiping.writeLock();
        try {
            key = newKey();
        } finally {
            wiping.unlockWrite(stamp);
        }
        long wipe = generation;
        java.util.concurrent.CompletableFuture<Void> done = new java.util.concurrent.CompletableFuture<>();
        restoring = done;
        Thread.ofVirtual().name("seclume-log-restore").start(() -> {
            try {
                synchronized (this) {
                    if (generation == wipe && !closed) {
                        try {
                            read();
                        } catch (RuntimeException | Error e) {
                            LOG.log(System.Logger.Level.WARNING, "seclume: the secrets could not be "
                                    + "read again after a restore; lines are masked for what could "
                                    + "be read: " + e.getMessage());
                            incomplete = true;
                            if (index == Index.FORGOTTEN) {
                                index = Index.EMPTY;
                            }
                        }
                    }
                    if (restoring == done) {
                        restoring = null;
                    }
                }
            } finally {
                done.complete(null);
            }
        });
        return done;
    }

    /**
     * Waits a bounded while for the reading after a restore; false when it is
     * not done by then - the line is then withheld, not written unmasked.
     */
    private boolean restored() {
        java.util.concurrent.CompletableFuture<Void> pending = restore();
        if (pending == null) {
            return true;
        }
        try {
            pending.get(RESTORE_WAIT_MILLIS, java.util.concurrent.TimeUnit.MILLISECONDS);
            return true;
        } catch (java.util.concurrent.TimeoutException notYet) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } catch (java.util.concurrent.ExecutionException cannot) {
            return true;
        }
    }

    /**
     * Makes {@code masker} the one {@link #maskInstalled} and the Logback
     * converters use; {@code null} uninstalls the one there is. Closing a
     * masker does not uninstall it - see {@link #close()}.
     */
    public static void install(SecretMasker masker) {
        installed = masker;
    }

    /** {@code text} masked by the installed masker - unchanged when there is none. */
    public static String maskInstalled(String text) {
        SecretMasker masker = installed;
        return masker == null ? text : masker.mask(text);
    }

    /** How many forms are looked for - several per secret long enough, see the class. */
    public int forms() {
        return index.forms().size();
    }

    /**
     * Reads every secret again and keeps its fingerprints instead of the old
     * ones. After a checkpoint, before the first line, it starts the reading
     * a restore needs instead - the key it would fingerprint with is wiped.
     */
    public synchronized void refresh() {
        if (index == Index.FORGOTTEN) {
            restore();
            return;
        }
        read();
    }

    private synchronized void read() {
        List<Form> next = new ArrayList<>();
        Map<String, List<Form>> kept = new LinkedHashMap<>();
        boolean missing = false;
        for (Map.Entry<String, SecretProvider> entry : providers.get().entrySet()) {
            List<Form> mine = new ArrayList<>();
            try (SecretScope secret = SecretScope.fromProvider(entry.getValue())) {
                if (secret.length() > 0) {
                    forms(entry.getKey(), secret.secret(), secret.length(), mine);
                }
            } catch (RuntimeException unavailable) {
                // Fail closed: what was looked for until now stays looked for.
                // A label that was never read is no earlier reading: its empty
                // list kept the next failed refresh from asking for a retry.
                List<Form> before = byLabel.get(entry.getKey());
                if (before != null && !before.isEmpty()) {
                    mine = before;
                } else {
                    before = null;
                    missing = true;
                }
                LOG.log(System.Logger.Level.WARNING, "seclume: the secret " + entry.getKey()
                        + " could not be read; " + (before != null
                        ? "the forms read before are still looked for: "
                        : "log lines are not masked for it until it can be: ")
                        + unavailable.getMessage());
            }
            kept.put(entry.getKey(), mine);
            next.addAll(mine);
            // A rotated secret: the old one is looked for one cycle longer.
            // MySQL's RETAIN CURRENT PASSWORD, a rollout in progress - the old
            // password is still good, and still turns up in lines, for a while.
            List<Form> before = byLabel.get(entry.getKey());
            if (before != null && !before.isEmpty() && !sameForms(before, mine)) {
                retiring.put(entry.getKey(), before);
            } else {
                retiring.remove(entry.getKey());
            }
            List<Form> old = retiring.get(entry.getKey());
            if (old != null) {
                next.addAll(old);
            }
        }
        retiring.keySet().retainAll(kept.keySet());
        byLabel = kept;
        if (missing) {
            incomplete = true;                      // and complete only once what was read is used
        }
        // Longest first: where two overlap, the longer one wins.
        next.sort(Comparator.comparingInt(Form::length).reversed());
        if (index != Index.FORGOTTEN && sameForms(index.forms(), next)) {
            incomplete = missing;
            return;                                 // as nearly always: nothing was rotated
        }
        Index made = Index.of(next, base(), form -> cover(form.tag()));
        // A line that is being masked meanwhile meets the closed numbers, or finds that it was
        // overtaken, and is masked again.
        long stamp = wiping.writeLock();
        try {
            index.close();
            index = made;
        } finally {
            wiping.unlockWrite(stamp);
        }
        incomplete = missing;
    }

    /** The secret's forms - itself as UTF-16, its Base64 - kept as fingerprints and tags. */
    private void forms(String label, MemorySegment utf8, int length, List<Form> into) {
        int units = utf16Units(utf8, length);
        if (units < 0) {
            LOG.log(System.Logger.Level.WARNING, "seclume: the secret " + label + " is not "
                    + "UTF-8 text, so log lines are not masked for it");
            return;
        }
        if (units < SHORTEST) {
            LOG.log(System.Logger.Level.WARNING, "seclume: the secret " + label + " is shorter "
                    + "than " + SHORTEST + " characters and is not looked for in log lines - "
                    + "it would mask ordinary words");
            return;
        }
        List<Form> mine = new ArrayList<>();
        try (SecretScope text = SecretScope.allocateConfined(units * 2)) {
            utf16(utf8, length, text.segment());
            mine.add(form(label, text.segment(), units));
        }
        for (boolean url : new boolean[] {false, true}) {
            base64Forms(label, utf8, length, url, mine);
        }
        try (SecretScope escaped = SecretScope.allocateConfined(length * 3 * 2)) {
            for (boolean form : new boolean[] {false, true}) {
                int count = percent(utf8, length, form, escaped.segment());
                if (count >= 0) {
                    mine.add(form(label, escaped.segment(), count));
                    // And with the hex digits in lower case, as some encoders write them.
                    if (lowerHex(escaped.segment(), count)) {
                        mine.add(form(label, escaped.segment(), count));
                    }
                }
            }
        }
        try (SecretScope escaped = SecretScope.allocateConfined(units * 2 * 2)) {
            int count = json(utf8, length, escaped.segment());
            if (count >= 0) {
                mine.add(form(label, escaped.segment(), count));
            }
        }
        // The same form twice (a secret no encoding changes) is looked for once.
        for (Form form : mine) {
            boolean seen = false;
            for (Form other : into) {
                seen |= other.label().equals(form.label()) && other.length() == form.length()
                        && java.util.Arrays.equals(other.tag(), form.tag());
            }
            if (!seen && form.length() >= SHORTEST) {
                into.add(form);
            }
        }
    }

    /**
     * The secret's Base64 with padding, and the characters of it that depend
     * on the secret alone when it starts 0, 1 or 2 bytes into a longer text:
     * of the stream's 6-bit characters, those wholly inside the secret's bits.
     * Standard or URL-safe; the URL-safe ones only where they differ.
     */
    private void base64Forms(String label, MemorySegment utf8, int length, boolean url,
            List<Form> into) {
        for (int shift = 0; shift <= 2; shift++) {
            int total = shift + length;
            int encoded = ((total + 2) / 3) * 4;
            try (SecretScope shifted = SecretScope.allocateConfined(total);
                 SecretScope base64 = SecretScope.allocateConfined(encoded * 2)) {
                MemorySegment.copy(utf8, 0, shifted.segment(), shift, length);
                base64(shifted.segment(), total, base64.segment());
                boolean differs = false;
                if (url) {
                    for (long i = 0; i < encoded; i++) {
                        char c = base64.segment().get(ValueLayout.JAVA_CHAR_UNALIGNED, 2 * i);
                        if (c == '+' || c == '/') {
                            differs = true;
                            base64.segment().set(ValueLayout.JAVA_CHAR_UNALIGNED, 2 * i,
                                    c == '+' ? '-' : '_');
                        }
                    }
                    if (!differs) {
                        // This offset reads the same in both alphabets; the next
                        // one has other characters, and may not.
                        continue;
                    }
                }
                if (shift == 0) {
                    into.add(form(label, base64.segment(), encoded));
                }
                int first = (8 * shift + 5) / 6;
                int end = 8 * total / 6;
                into.add(form(label, base64.segment().asSlice(2L * first), end - first));
            }
        }
    }

    /**
     * The secret percent-encoded into {@code out} - RFC 3986's unreserved
     * characters kept, or, {@code form}, {@code URLEncoder}'s way (a blank as
     * {@code +}, {@code *} kept, {@code ~} encoded) - and its length, or -1
     * where it is the secret itself.
     */
    static int percent(MemorySegment utf8, int length, boolean form, MemorySegment out) {
        int at = 0;
        boolean changed = false;
        for (int i = 0; i < length; i++) {
            int b = utf8.get(ValueLayout.JAVA_BYTE, i) & 0xff;
            boolean kept = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
                    || b == '-' || b == '.' || b == '_' || (form ? b == '*' : b == '~');
            if (kept) {
                out.set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * at++, (char) b);
            } else if (form && b == ' ') {
                out.set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * at++, '+');
                changed = true;
            } else {
                out.set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * at++, '%');
                out.set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * at++, HEX.charAt(b >>> 4));
                out.set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * at++, HEX.charAt(b & 0xf));
                changed = true;
            }
        }
        return changed ? at : -1;
    }

    /**
     * Makes the hex digits of every {@code %XX} in {@code text} lower case;
     * whether that changed any. A {@code %} in percent-encoded text is always
     * the start of one - a literal one is {@code %25}.
     */
    static boolean lowerHex(MemorySegment text, int count) {
        boolean changed = false;
        for (int i = 0; i + 2 < count; i++) {
            if (text.get(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * i) != '%') {
                continue;
            }
            for (int k = 1; k <= 2; k++) {
                char c = text.get(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * (i + k));
                if (c >= 'A' && c <= 'F') {
                    text.set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * (i + k), (char) (c + 32));
                    changed = true;
                }
            }
            i += 2;
        }
        return changed;
    }

    /**
     * The secret as a JSON string's content into {@code out} - {@code "},
     * {@code \}, line breaks and tabs escaped - and its length in characters,
     * or -1 where it has none of them.
     */
    static int json(MemorySegment utf8, int length, MemorySegment out) {
        int units = utf16Units(utf8, length);
        try (SecretScope text = SecretScope.allocateConfined(Math.max(1, units * 2))) {
            utf16(utf8, length, text.segment());
            int at = 0;
            boolean changed = false;
            for (int i = 0; i < units; i++) {
                char c = text.segment().get(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * i);
                char escape = switch (c) {
                    case '"' -> '"';
                    case '\\' -> '\\';
                    case '\n' -> 'n';
                    case '\r' -> 'r';
                    case '\t' -> 't';
                    default -> 0;
                };
                if (escape != 0) {
                    out.set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * at++, '\\');
                    out.set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * at++, escape);
                    changed = true;
                } else {
                    out.set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * at++, c);
                }
            }
            return changed ? at : -1;
        }
    }

    private Form form(String label, MemorySegment units, int count) {
        long base = base();
        long fingerprint = 0;
        for (int i = 0; i < count; i++) {
            fingerprint = fingerprint * base + units.get(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * i);
        }
        byte[] tag = tag(units, count);
        return new Form(label, count, fingerprint ^ cover(tag), tag);
    }

    /**
     * What the fingerprint beside {@code tag} is covered with on the heap. The tags are of
     * texts, an even number of bytes; this is of an odd one, and never one of them.
     */
    private long cover(byte[] tag) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment of = arena.allocate(tag.length + 1L);
            MemorySegment.copy(tag, 0, of, ValueLayout.JAVA_BYTE, 0, tag.length);
            MemorySegment out = hmac(arena, of, of.byteSize());
            long cover = out.get(ValueLayout.JAVA_LONG_UNALIGNED, 0);
            out.fill((byte) 0);
            return cover;
        }
    }

    private byte[] tag(MemorySegment units, int count) {
        try (Arena arena = Arena.ofConfined()) {
            return hmac(arena, units, 2L * count).toArray(ValueLayout.JAVA_BYTE);
        }
    }

    private MemorySegment hmac(Arena arena, MemorySegment of, long length) {
        try (Hmac hmac = new Hmac(HashAlgorithm.SHA_256, key.segment(), 0, 32)) {
            hmac.update(of, 0, length);
            MemorySegment out = arena.allocate(32);
            hmac.doFinal(out, 0);
            return out;
        }
    }

    /** An odd multiplier from the key: odd, so that it is invertible modulo 2^64. */
    private long base() {
        return key.segment().get(ValueLayout.JAVA_LONG_UNALIGNED, 0) | 1L;
    }

    /**
     * {@code text} with every secret found in it replaced by
     * {@code [redacted:<label>]} - the same instance when there is none. A
     * closed masker can no longer tell: it returns a notice that the line was
     * withheld.
     */
    public String mask(String text) {
        if (text == null) {
            return null;
        }
        for (int attempt = 0; attempt < 2; attempt++) {
            long stamp = wiping.tryOptimisticRead();
            String masked;
            try {
                masked = maskOnce(text);
            } catch (IllegalStateException wiped) {
                // The key was closed under the scan: a wipe or a close. Not
                // trusted - and not let through as it was.
                continue;
            }
            if (CLOSED.equals(masked) || WITHHELD.equals(masked)) {
                return masked;
            }
            if (stamp != 0 && wiping.validate(stamp)) {
                return masked;
            }
        }
        // Overtaken twice: now a refresh or a wipe waits for this line.
        long stamp = wiping.readLock();
        try {
            return closed ? CLOSED : index == Index.FORGOTTEN ? WITHHELD : maskOnce(text);
        } finally {
            wiping.unlockRead(stamp);
        }
    }

    /** One masking of {@code text}, trusted only if no wipe overtook it - see mask. */
    private String maskOnce(String text) {
        if (closed) {
            return CLOSED;
        }
        // One reading of the index decides: a wipe that lands while this line
        // waits leaves the line withheld, never treated as "no secrets".
        Index scanned = index;
        if (scanned == Index.FORGOTTEN) {
            if (!restored()) {
                return WITHHELD;
            }
            scanned = index;
            if (scanned == Index.FORGOTTEN) {
                return WITHHELD;
            }
        }
        List<Form> now = scanned.forms();
        if (now.isEmpty()) {
            return text;
        }
        List<int[]> hits = scan(scanned, text.length(), text::charAt, null, null);
        // The secret as encoders write it is more than the forms above: an
        // encoder that percent-encodes only what its part of a URL does not
        // allow (java.net.URI, Spring's, OkHttp's: p@ss%20word), or a JSON
        // writer that escapes = ' < > & as backslash-u-003d (Gson's default). So the line
        // is also read decoded - percent-decoded, with and without + for a
        // blank, and JSON-unescaped - in native memory, and a secret found
        // there is masked where its encoded form stands in the line. A view is
        // made only where the line has something it decodes: native memory for
        // every '+' of a timestamp's offset, every '\\' of a path and every '&'
        // of a URL cost each such line many times a plain one.
        if (percentEscaped(text)) {
            hits = viewed(scanned, text, View.PERCENT, hits);
            hits = viewed(scanned, text, View.FORM, hits);
        } else if (text.indexOf('+') >= 0) {
            // A '+' for a blank and nothing else: the view is the line itself,
            // character for character - no copy of it needed.
            hits = merged(hits, scan(scanned, text.length(), i -> {
                char c = text.charAt(i);
                return c == '+' ? ' ' : c;
            }, null, null));
        }
        if (jsonEscaped(text)) {
            hits = viewed(scanned, text, View.JSON, hits);
        }
        // XML and HTML: java.util.logging's XMLFormatter, Log4j 2's %enc{...}{XML}
        // and {HTML}, XML and HTML layouts write & < > " ' as entities, named or numeric.
        if (hasReference(text)) {
            hits = viewed(scanned, text, View.MARKUP, hits);
        }
        if (hits == null) {
            return text;
        }
        hits.sort(Comparator.comparingInt(hit -> hit[0]));
        StringBuilder masked = new StringBuilder(text.length());
        int at = 0;
        for (int[] hit : hits) {
            if (hit[1] <= at) {
                continue;                          // inside what was masked already
            }
            if (hit[0] < at) {
                at = hit[1];                       // overlaps: the mask goes on to its end
                continue;
            }
            masked.append(text, at, hit[0]).append("[redacted:").append(now.get(hit[2]).label())
                    .append(']');
            at = hit[1];
        }
        return masked.append(text, at, text.length()).toString();
    }

    /** A character of a text or of a view of it. */
    @FunctionalInterface
    private interface Chars {
        char at(int i);
    }

    /**
     * Where the forms are in {@code size} characters: {start, end, form}, in the
     * text's own positions - through {@code from} and {@code to} for a view.
     */
    private List<int[]> scan(Index scanned, int size, Chars chars, int[] from, int[] to) {
        List<Form> now = scanned.forms();
        MemorySegment numbers = scanned.numbers().segment();
        long base = numbers.get(ValueLayout.JAVA_LONG_UNALIGNED, 0);
        List<int[]> hits = null;
        for (int l = 0; l < scanned.lengths().length; l++) {
            int length = scanned.lengths()[l];
            if (length > size) {
                continue;
            }
            long power = numbers.get(ValueLayout.JAVA_LONG_UNALIGNED, Index.powerAt(l));
            int first = scanned.first()[l];
            int last = scanned.first()[l + 1];
            // Most lengths have one form: its fingerprint is read once, and not at each window.
            long only = numbers.get(ValueLayout.JAVA_LONG_UNALIGNED, scanned.fingerprintAt(first));
            long rolling = 0;
            for (int i = 0; i < length; i++) {
                rolling = rolling * base + chars.at(i);
            }
            for (int start = 0; ; start++) {
                for (int f = first; f < last; f++) {
                    if ((f == first ? only : numbers.get(ValueLayout.JAVA_LONG_UNALIGNED,
                                    scanned.fingerprintAt(f))) == rolling
                            && (hits == null || !covered(hits, start, start + length))
                            && confirmed(chars, start, now.get(f))) {
                        if (hits == null) {
                            hits = new ArrayList<>();
                        }
                        hits.add(new int[] {start, start + length, f});
                    }
                }
                if (start + length >= size) {
                    break;
                }
                rolling = (rolling - chars.at(start) * power) * base + chars.at(start + length);
            }
        }
        if (hits != null && from != null) {
            for (int[] hit : hits) {
                int end = to[hit[1] - 1];
                hit[0] = from[hit[0]];
                hit[1] = end;
            }
        }
        return hits;
    }

    /** How a line is read decoded. */
    private enum View { PERCENT, FORM, JSON, MARKUP }

    private static List<int[]> merged(List<int[]> hits, List<int[]> found) {
        if (found == null) {
            return hits;
        }
        if (hits == null) {
            return found;
        }
        hits.addAll(found);
        return hits;
    }

    /** Whether {@code text} has a {@code %XX} - what the percent views decode. */
    static boolean percentEscaped(String text) {
        for (int i = text.indexOf('%'); i >= 0; i = text.indexOf('%', i + 1)) {
            if (hexAt(text, i)) {
                return true;
            }
        }
        return false;
    }

    /** Whether {@code text} has an escape {@link #unescaped} reads. */
    static boolean jsonEscaped(String text) {
        for (int i = text.indexOf('\\'); i >= 0 && i + 1 < text.length(); i = text.indexOf('\\', i + 1)) {
            switch (text.charAt(i + 1)) {
                case '"', '\\', '/', 'n', 'r', 't', 'b', 'f':
                    return true;
                case 'u':
                    if (i + 6 <= text.length() && isHex(text, i + 2, i + 6)) {
                        return true;
                    }
                    break;
                default:
                    break;
            }
        }
        return false;
    }

    /** Whether {@code text} has a character reference {@link #entitiesRead} reads. */
    static boolean hasReference(String text) {
        int nextSemicolon = -1;
        for (int i = text.indexOf('&'); i >= 0; i = text.indexOf('&', i + 1)) {
            if (nextSemicolon != Integer.MAX_VALUE && nextSemicolon < i + 2) {
                int found = text.indexOf(';', i + 2);
                nextSemicolon = found < 0 ? Integer.MAX_VALUE : found;
            }
            if (nextSemicolon == Integer.MAX_VALUE) {
                return false;
            }
            if (nextSemicolon <= i + 32 && entity(text, i + 1, nextSemicolon) >= 0) {
                return true;
            }
        }
        return false;
    }

    /** {@code hits} and those found in {@code text} read as {@code view}. */
    private List<int[]> viewed(Index scanned, String text, View view, List<int[]> hits) {
        int size = text.length();
        int[] from = new int[size];
        int[] to = new int[size];
        // Ordinary memory, wiped: the line is a String as it is. Secret pages end at the memlock
        // limit, and a line of some megabytes was withheld for that - "after a restore".
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment both = arena.allocate(Math.max(1, size) * 3L);
            try {
                return viewed(scanned, text, view, hits, both.asSlice(0, Math.max(1, size) * 2L),
                        both.asSlice(Math.max(1, size) * 2L), from, to);
            } finally {
                both.fill((byte) 0);
            }
        }
    }

    private List<int[]> viewed(Index scanned, String text, View view, List<int[]> hits,
            MemorySegment out, MemorySegment bytes, int[] from, int[] to) {
        int count = switch (view) {
            case JSON -> unescaped(text, out, from, to);
            case MARKUP -> entitiesRead(text, out, from, to);
            default -> percentDecoded(text, view == View.FORM, out, bytes, from, to);
        };
        if (count < 0) {
            return hits;                              // nothing decoded: the text itself
        }
        return merged(hits, scan(scanned, count,
                i -> out.get(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * i), from, to));
    }

    /**
     * {@code text} percent-decoded into {@code out} as UTF-16 - UTF-8 runs of
     * {@code %XX} as their characters, and with {@code form} a {@code +} as a
     * blank - its length, or -1 where nothing was decoded. {@code from} and
     * {@code to} get where each character's encoding begins and ends.
     */
    static int percentDecoded(String text, boolean form, MemorySegment out, MemorySegment bytes,
            int[] from, int[] to) {
        int at = 0;
        boolean changed = false;
        int i = 0;
        // Where each decoded byte's %XX ends - one buffer for the whole text, as
        // large as its longest run can be: one per run made every run cost the
        // whole text's length.
        int[] ends = null;
        while (i < text.length()) {
            char c = text.charAt(i);
            if (c == '%' && hexAt(text, i)) {
                int start = i;
                int n = 0;
                if (ends == null) {
                    ends = new int[(text.length() - i) / 3];
                }
                while (i < text.length() && text.charAt(i) == '%' && hexAt(text, i)) {
                    bytes.set(ValueLayout.JAVA_BYTE, n, (byte) Integer.parseInt(text, i + 1, i + 3, 16));
                    i += 3;
                    ends[n++] = i;
                }
                // The run as UTF-8, a character at a time; a byte that is not
                // part of a whole sequence stands for itself.
                int k = 0;
                while (k < n) {
                    int b = bytes.get(ValueLayout.JAVA_BYTE, k) & 0xff;
                    int length = b < 0x80 ? 1 : (b & 0xe0) == 0xc0 ? 2 : (b & 0xf0) == 0xe0 ? 3
                            : (b & 0xf8) == 0xf0 ? 4 : 1;
                    if (k + length > n) {
                        length = 1;
                    }
                    int units = length == 1 ? 1 : utf16Units(bytes.asSlice(k, length), length);
                    if (units < 0) {
                        length = 1;
                        units = 1;
                    }
                    int begin = k == 0 ? start : ends[k - 1];
                    if (length == 1) {
                        out.set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * at, (char) b);
                    } else {
                        utf16(bytes.asSlice(k, length), length, out.asSlice(2L * at, 2L * units));
                    }
                    for (int u = 0; u < units; u++) {
                        from[at + u] = begin;
                        to[at + u] = ends[k + length - 1];
                    }
                    at += units;
                    k += length;
                }
                changed = true;
                continue;
            }
            char put = form && c == '+' ? ' ' : c;
            changed |= put != c;
            out.set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * at, put);
            from[at] = i;
            to[at] = i + 1;
            at++;
            i++;
        }
        return changed ? at : -1;
    }

    private static boolean hexAt(String text, int percent) {
        return percent + 2 < text.length() && Character.digit(text.charAt(percent + 1), 16) >= 0
                && Character.digit(text.charAt(percent + 2), 16) >= 0;
    }

    /**
     * {@code text} with JSON's escapes read - a backslash, u and four hex digits, and the short ones -
     * into {@code out}, its length, or -1 where there were none.
     */
    static int unescaped(String text, MemorySegment out, int[] from, int[] to) {
        int at = 0;
        boolean changed = false;
        int i = 0;
        while (i < text.length()) {
            char c = text.charAt(i);
            int next = i + 1;
            if (c == '\\' && i + 1 < text.length()) {
                char e = text.charAt(i + 1);
                char decoded = switch (e) {
                    case '"', '\\', '/' -> e;
                    case 'n' -> '\n';
                    case 'r' -> '\r';
                    case 't' -> '\t';
                    case 'b' -> '\b';
                    case 'f' -> '\f';
                    default -> 0;
                };
                if (e == 'u' && i + 6 <= text.length()
                        && isHex(text, i + 2, i + 6)) {
                    c = (char) Integer.parseInt(text, i + 2, i + 6, 16);
                    next = i + 6;
                    changed = true;
                } else if (decoded != 0) {
                    c = decoded;
                    next = i + 2;
                    changed = true;
                }
            }
            out.set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * at, c);
            from[at] = i;
            to[at] = next;
            at++;
            i = next;
        }
        return changed ? at : -1;
    }

    /**
     * {@code text} with XML's and HTML's character references read - {@code &amp;},
     * {@code &lt;}, {@code &gt;}, {@code &quot;}, {@code &apos;}, and {@code &#NN;} or
     * {@code &#xHH;} for any character - into {@code out}, its length, or -1 where there
     * were none. A reference that is none of these stands for itself.
     */
    static int entitiesRead(String text, MemorySegment out, int[] from, int[] to) {
        int at = 0;
        boolean changed = false;
        int i = 0;
        // The next ';' at or after a position, found once and looked for again
        // only once it is behind: a line of nothing but '&' read each of them
        // up to 32 characters on.
        int nextSemicolon = -1;
        while (i < text.length()) {
            int end = -1;
            if (text.charAt(i) == '&') {
                if (nextSemicolon != Integer.MAX_VALUE && nextSemicolon < i + 2) {
                    int found = text.indexOf(';', i + 2);
                    nextSemicolon = found < 0 ? Integer.MAX_VALUE : found;
                }
                end = nextSemicolon <= i + 32 ? nextSemicolon : -1;
            }
            int point = end > 0 ? entity(text, i + 1, end) : -1;
            if (point < 0) {
                out.set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * at, text.charAt(i));
                from[at] = i;
                to[at] = i + 1;
                at++;
                i++;
                continue;
            }
            for (char c : Character.toChars(point)) {
                out.set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * at, c);
                from[at] = i;
                to[at] = end + 1;
                at++;
            }
            changed = true;
            i = end + 1;
        }
        return changed ? at : -1;
    }

    /** The character the reference between {@code start} and {@code end} names, or -1. */
    static int entity(String text, int start, int end) {
        String name = text.substring(start, end);
        switch (name) {
            case "amp": return '&';
            case "lt": return '<';
            case "gt": return '>';
            case "quot": return '"';
            case "apos": return '\'';
            default: break;
        }
        if (name.length() < 2 || name.charAt(0) != '#') {
            return -1;
        }
        boolean hex = name.charAt(1) == 'x' || name.charAt(1) == 'X';
        int radix = hex ? 16 : 10;
        int first = hex ? 2 : 1;
        if (first == name.length()) {
            return -1;
        }
        long point = 0;
        for (int k = first; k < name.length(); k++) {
            char c = name.charAt(k);
            // ASCII digits only, as XML has them; leading zeros allowed.
            int d = c >= '0' && c <= '9' ? c - '0'
                    : hex && c >= 'a' && c <= 'f' ? c - 'a' + 10
                    : hex && c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
            if (d < 0) {
                return -1;
            }
            point = point * radix + d;
            if (point > Character.MAX_CODE_POINT) {
                return -1;
            }
        }
        return (int) point;
    }

    private static boolean isHex(String text, int start, int end) {
        for (int i = start; i < end; i++) {
            if (Character.digit(text.charAt(i), 16) < 0) {
                return false;
            }
        }
        return true;
    }

    /**
     * Whether a match lies wholly inside one found already. Only then is it
     * nothing new: one that overlaps a found one only in part reaches beyond
     * it, and dropped, that part of the shorter secret went out unmasked. The
     * masking takes the union of what overlaps.
     */
    private static boolean covered(List<int[]> hits, int start, int end) {
        for (int[] hit : hits) {
            if (start >= hit[0] && end <= hit[1]) {
                return true;
            }
        }
        return false;
    }

    /** Whether the window's tag is the form's - the window copied to native memory and wiped. */
    private boolean confirmed(Chars text, int start, Form form) {
        try (SecretScope window = SecretScope.allocateConfined(form.length() * 2)) {
            for (int i = 0; i < form.length(); i++) {
                window.segment().set(ValueLayout.JAVA_CHAR_UNALIGNED, 2L * i,
                        text.at(start + i));
            }
            byte[] tag = tag(window.segment(), form.length());
            int difference = 0;
            for (int i = 0; i < tag.length; i++) {
                difference |= tag[i] ^ form.tag()[i];
            }
            return difference == 0;
        }
    }

    /** How many UTF-16 code units {@code length} bytes of UTF-8 decode to, or -1 if they are not UTF-8. */
    static int utf16Units(MemorySegment utf8, int length) {
        int units = 0;
        int i = 0;
        while (i < length) {
            int b = utf8.get(ValueLayout.JAVA_BYTE, i) & 0xff;
            int bytes = b < 0x80 ? 1 : (b & 0xe0) == 0xc0 ? 2 : (b & 0xf0) == 0xe0 ? 3
                    : (b & 0xf8) == 0xf0 ? 4 : -1;
            if (bytes < 0 || i + bytes > length) {
                return -1;
            }
            for (int k = 1; k < bytes; k++) {
                if ((utf8.get(ValueLayout.JAVA_BYTE, i + k) & 0xc0) != 0x80) {
                    return -1;
                }
            }
            units += bytes == 4 ? 2 : 1;
            i += bytes;
        }
        return units;
    }

    /** Decodes valid UTF-8 into UTF-16 code units, in native memory. */
    static void utf16(MemorySegment utf8, int length, MemorySegment out) {
        int i = 0;
        long at = 0;
        while (i < length) {
            int b = utf8.get(ValueLayout.JAVA_BYTE, i) & 0xff;
            int code;
            int bytes;
            if (b < 0x80) {
                code = b;
                bytes = 1;
            } else if ((b & 0xe0) == 0xc0) {
                code = b & 0x1f;
                bytes = 2;
            } else if ((b & 0xf0) == 0xe0) {
                code = b & 0x0f;
                bytes = 3;
            } else {
                code = b & 0x07;
                bytes = 4;
            }
            for (int k = 1; k < bytes; k++) {
                code = (code << 6) | (utf8.get(ValueLayout.JAVA_BYTE, i + k) & 0x3f);
            }
            i += bytes;
            if (code >= 0x10000) {
                int v = code - 0x10000;
                out.set(ValueLayout.JAVA_CHAR_UNALIGNED, at, (char) (0xd800 | (v >>> 10)));
                out.set(ValueLayout.JAVA_CHAR_UNALIGNED, at + 2, (char) (0xdc00 | (v & 0x3ff)));
                at += 4;
            } else {
                out.set(ValueLayout.JAVA_CHAR_UNALIGNED, at, (char) code);
                at += 2;
            }
        }
    }

    /** {@code length} bytes as Base64 with padding, one UTF-16 code unit per character. */
    static void base64(MemorySegment data, int length, MemorySegment out) {
        long at = 0;
        for (int i = 0; i < length; i += 3) {
            int b0 = data.get(ValueLayout.JAVA_BYTE, i) & 0xff;
            int b1 = i + 1 < length ? data.get(ValueLayout.JAVA_BYTE, i + 1) & 0xff : 0;
            int b2 = i + 2 < length ? data.get(ValueLayout.JAVA_BYTE, i + 2) & 0xff : 0;
            out.set(ValueLayout.JAVA_CHAR_UNALIGNED, at, BASE64.charAt(b0 >>> 2));
            out.set(ValueLayout.JAVA_CHAR_UNALIGNED, at + 2,
                    BASE64.charAt(((b0 & 3) << 4) | (b1 >>> 4)));
            out.set(ValueLayout.JAVA_CHAR_UNALIGNED, at + 4, i + 1 < length
                    ? BASE64.charAt(((b1 & 0xf) << 2) | (b2 >>> 6)) : '=');
            out.set(ValueLayout.JAVA_CHAR_UNALIGNED, at + 6, i + 2 < length
                    ? BASE64.charAt(b2 & 0x3f) : '=');
            at += 8;
        }
    }

    /**
     * Forgets every fingerprint and wipes the key; the providers stay open.
     * Installed, it stays installed, and every line masked with it from now
     * on is withheld - a framework that closes it on shutdown, or on a start
     * that failed, still logs. Uninstall it with {@code install(null)}, or
     * install another, to have lines written as they are.
     */
    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        long stamp = wiping.writeLock();
        try {
            closed = true;
            generation++;
            index.close();
            index = Index.EMPTY;
            key.close();
        } finally {
            wiping.unlockWrite(stamp);
        }
    }
}

package space.seclume.build.pit;

import java.io.Reader;
import java.util.Locale;
import java.util.Optional;

import org.pitest.mutationtest.History;
import org.pitest.mutationtest.HistoryFactory;
import org.pitest.mutationtest.HistoryParams;
import org.pitest.mutationtest.incremental.WriterFactory;
import org.pitest.plugin.Feature;
import org.pitest.plugin.FeatureParameter;
import org.pitest.plugin.FeatureSetting;

/**
 * The feature {@code +SECLUME_HISTORY}, with {@code historyInputFile} and
 * {@code historyOutputFile}: {@code +SECLUME_HISTORY(mode[verify])} runs every
 * mutant and checks the history against them instead of taking it over.
 */
public final class SeclumeHistoryFactory implements HistoryFactory {

    static final String FEATURE = "SECLUME_HISTORY";

    @Override
    public History makeHistory(HistoryParams params, WriterFactory output, Optional<Reader> input) {
        FeatureSetting setting = params.featureSettings().getSettingForFeature(FEATURE);
        String mode = setting == null ? "reuse" : setting.getString("mode").orElse("reuse");
        SeclumeHistory.Mode m = switch (mode.toLowerCase(Locale.ROOT)) {
            case "reuse" -> SeclumeHistory.Mode.REUSE;
            case "verify" -> SeclumeHistory.Mode.VERIFY;
            default -> throw new IllegalArgumentException(FEATURE + ": mode is reuse or verify, not " + mode);
        };
        return new SeclumeHistory(params.data(), output, input, m);
    }

    @Override
    public Feature provides() {
        return Feature.named(FEATURE)
                .withOnByDefault(false)
                .withDescription("A mutant's result from the last run, taken over only when nothing it depends on changed")
                .withParameter(FeatureParameter.named("mode")
                        .withDescription("reuse (default) or verify: run every mutant and compare"));
    }

    @Override
    public String description() {
        return "seclume's mutation history";
    }
}

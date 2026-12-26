package space.seclume.pool;

import java.util.List;

/** Several {@link PoolListener}s as one - an array walked in order, nothing else on the hot path. */
final class Listeners implements PoolListener {

    private final PoolListener[] all;

    private Listeners(PoolListener[] all) {
        this.all = all;
    }

    /** {@code null} for none, the listener itself for one, a fan-out for more. */
    static PoolListener of(List<PoolListener> listeners) {
        PoolListener[] all = listeners.toArray(new PoolListener[0]);
        return all.length == 0 ? null : all.length == 1 ? all[0] : new Listeners(all);
    }

    /** Each is told, whatever the one before it throws. */
    private void each(java.util.function.Consumer<PoolListener> event) {
        for (PoolListener listener : all) {
            try {
                event.accept(listener);
            } catch (Throwable ignored) {
                // Its own data point; see SeclumePool.tell.
            }
        }
    }

    @Override
    public void acquired(long waitedNanos) {
        each(listener -> listener.acquired(waitedNanos));
    }

    @Override
    public void released(long heldNanos) {
        each(listener -> listener.released(heldNanos));
    }

    @Override
    public void opened(long tookNanos) {
        each(listener -> listener.opened(tookNanos));
    }

    @Override
    public void resetRefused() {
        each(PoolListener::resetRefused);
    }
}

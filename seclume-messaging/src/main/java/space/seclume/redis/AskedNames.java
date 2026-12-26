package space.seclume.redis;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

import io.netty.resolver.AddressResolver;
import io.netty.resolver.AddressResolverGroup;
import io.netty.util.concurrent.EventExecutor;
import io.netty.util.concurrent.Future;
import io.netty.util.concurrent.Promise;

/**
 * Netty's resolver, whose addresses keep the name that was asked for.
 *
 * <p>Its own answers carry the name the DNS search list completed: {@code redis} comes back as
 * {@code redis.default.svc.cluster.local}. That is no host of the URL, so the node was taken for
 * one that somebody else had named and got no password - no login in Kubernetes by a service's
 * short name - and its certificate was checked against the completed name rather than the one
 * the application had written.
 */
final class AskedNames extends AddressResolverGroup<SocketAddress> {

    private final AddressResolverGroup<?> group;

    AskedNames(AddressResolverGroup<?> group) {
        this.group = group;
    }

    @Override
    @SuppressWarnings("unchecked")
    protected AddressResolver<SocketAddress> newResolver(EventExecutor executor) {
        return new Keeping((AddressResolver<SocketAddress>) group.getResolver(executor), executor);
    }

    /** {@code answer}, by the name of {@code asked}. */
    static SocketAddress named(SocketAddress asked, SocketAddress answer) {
        if (asked instanceof InetSocketAddress wanted && answer instanceof InetSocketAddress found
                && found.getAddress() != null
                && !wanted.getHostString().equals(found.getHostString())) {
            try {
                return new InetSocketAddress(InetAddress.getByAddress(wanted.getHostString(),
                        found.getAddress().getAddress()), found.getPort());
            } catch (UnknownHostException impossible) {
                return answer;                   // an address has four bytes or sixteen
            }
        }
        return answer;
    }

    private static final class Keeping implements AddressResolver<SocketAddress> {

        private final AddressResolver<SocketAddress> resolver;
        private final EventExecutor executor;

        Keeping(AddressResolver<SocketAddress> resolver, EventExecutor executor) {
            this.resolver = resolver;
            this.executor = executor;
        }

        @Override
        public boolean isSupported(SocketAddress address) {
            return resolver.isSupported(address);
        }

        @Override
        public boolean isResolved(SocketAddress address) {
            return resolver.isResolved(address);
        }

        @Override
        public Future<SocketAddress> resolve(SocketAddress address) {
            return resolve(address, executor.newPromise());
        }

        @Override
        public Future<SocketAddress> resolve(SocketAddress address, Promise<SocketAddress> promise) {
            resolver.resolve(address).addListener((Future<SocketAddress> done) -> {
                if (done.isSuccess()) {
                    promise.trySuccess(named(address, done.getNow()));
                } else {
                    promise.tryFailure(done.cause());
                }
            });
            return promise;
        }

        @Override
        public Future<List<SocketAddress>> resolveAll(SocketAddress address) {
            return resolveAll(address, executor.newPromise());
        }

        @Override
        public Future<List<SocketAddress>> resolveAll(SocketAddress address,
                                                      Promise<List<SocketAddress>> promise) {
            resolver.resolveAll(address).addListener((Future<List<SocketAddress>> done) -> {
                if (done.isSuccess()) {
                    List<SocketAddress> named = new ArrayList<>();
                    for (SocketAddress one : done.getNow()) {
                        named.add(named(address, one));
                    }
                    promise.trySuccess(named);
                } else {
                    promise.tryFailure(done.cause());
                }
            });
            return promise;
        }

        @Override
        public void close() {
            // The group's, which goes on with every other client of this JVM.
        }
    }
}

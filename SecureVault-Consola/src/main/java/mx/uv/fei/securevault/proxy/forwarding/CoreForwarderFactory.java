package mx.uv.fei.securevault.proxy.forwarding;


import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.time.Clock;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;

import mx.uv.fei.securevault.proxy.config.ProxyConfig;
import mx.uv.fei.securevault.proxy.security.MessageSigner;


public final class CoreForwarderFactory {

    private static final String DEADLINE_THREAD_NAME = "core-request-deadline";

    private CoreForwarderFactory() {
    }

    public static CoreForwarder create(ProxyConfig config) throws IOException, GeneralSecurityException {
        KeyStore trustStore;
        try {
            trustStore = TrustStoreLoader.load(Paths.get(config.getTrustStorePath()), config.getTrustStorePassword());
        } finally {
            config.getTrustStorePassword().wipe();
        }
        SignedEnvelopeFactory envelopeFactory = new SignedEnvelopeFactory(config.getAccessKeyId(),
                new MessageSigner(config.getProxyKey()), Clock.systemUTC(), CoreForwarderFactory::newNonce,
                config.getMaxEnvelopeBytes());
        CoreSocketFactory socketFactory = new CoreSocketFactory(CoreSocketFactory.createContext(trustStore),
                new InetSocketAddress(config.getCoreHost(), config.getCorePort()), config.getConnectTimeoutMillis(),
                config.getResponseTimeoutMillis());

        return new CoreForwarder(envelopeFactory, socketFactory, new ResponseLineReader(config.getMaxResponseBytes()),
                new RequestDeadline(newDeadlineScheduler(), config.getResponseTimeoutMillis()));
    }

    private static String newNonce() {
        return UUID.randomUUID().toString();
    }

    private static ScheduledExecutorService newDeadlineScheduler() {
        return Executors.newSingleThreadScheduledExecutor(CoreForwarderFactory::newDaemonThread);
    }

    private static Thread newDaemonThread(Runnable task) {
        Thread thread = new Thread(task, DEADLINE_THREAD_NAME);
        thread.setDaemon(true);

        return thread;
    }
}

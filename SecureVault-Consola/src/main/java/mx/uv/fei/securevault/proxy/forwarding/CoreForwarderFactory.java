package mx.uv.fei.securevault.proxy.forwarding;


import java.io.IOException;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.UUID;

import mx.uv.fei.securevault.proxy.config.ProxyConfig;
import mx.uv.fei.securevault.proxy.security.MessageSigner;


public final class CoreForwarderFactory {

    private CoreForwarderFactory() {
    }

    public static CoreForwarder create(ProxyConfig config) throws IOException, GeneralSecurityException {
        SignedEnvelopeFactory envelopeFactory = new SignedEnvelopeFactory(config.getAccessKeyId(),
                new MessageSigner(config.getProxyKey()), Clock.systemUTC(), CoreForwarderFactory::newNonce,
                config.getMaxEnvelopeBytes());

        return new CoreForwarder(envelopeFactory, CoreSocketFactory.fromConfig(config),
                new ResponseLineReader(config.getMaxResponseBytes()));
    }

    private static String newNonce() {
        return UUID.randomUUID().toString();
    }
}

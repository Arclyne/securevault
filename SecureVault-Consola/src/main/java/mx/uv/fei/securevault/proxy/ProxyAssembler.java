package mx.uv.fei.securevault.proxy;


import java.io.IOException;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.UUID;

import mx.uv.fei.securevault.channel.AesGcmCipher;
import mx.uv.fei.securevault.channel.RequestOpener;
import mx.uv.fei.securevault.channel.ResponseSealer;
import mx.uv.fei.securevault.proxy.config.ClientChannelConfig;
import mx.uv.fei.securevault.proxy.config.ProxyConfig;
import mx.uv.fei.securevault.proxy.forwarding.CoreForwarderFactory;
import mx.uv.fei.securevault.proxy.intake.CryptoPolicy;
import mx.uv.fei.securevault.proxy.intake.FreshnessGuard;
import mx.uv.fei.securevault.proxy.intake.ProxyKeyLoader;
import mx.uv.fei.securevault.proxy.listener.ClientListener;
import mx.uv.fei.securevault.proxy.pipeline.ClientRequestPipeline;
import mx.uv.fei.securevault.proxy.pipeline.ErrorReplyFactory;


public final class ProxyAssembler {

    private static final String WEAK_CRYPTO_MESSAGE =
            "This JVM does not allow AES-256; update to Java 8u161 or newer";

    private ProxyAssembler() {
    }

    public static ClientListener assemble(ProxyConfig config, Clock clock)
            throws IOException, GeneralSecurityException {
        requireStrongCrypto();
        ClientChannelConfig channel = config.getClientChannel();
        AesGcmCipher cipher = new AesGcmCipher(new SecureRandom());
        ClientRequestPipeline pipeline = new ClientRequestPipeline(new RequestOpener(loadProxyKey(channel), cipher),
                new FreshnessGuard(clock, channel.getMaxClockSkewSeconds(), channel.getNonceCapacity()),
                CoreForwarderFactory.create(config), new ResponseSealer(cipher),
                new ErrorReplyFactory(ProxyAssembler::newTraceId));

        return ClientListener.open(config.getListener(), pipeline, clock);
    }

    private static void requireStrongCrypto() throws NoSuchAlgorithmException {
        if (!CryptoPolicy.allowsChannelAes()) {
            throw new NoSuchAlgorithmException(WEAK_CRYPTO_MESSAGE);
        }
    }

    private static PrivateKey loadProxyKey(ClientChannelConfig channel) throws IOException, GeneralSecurityException {
        PrivateKey proxyKey;
        try {
            proxyKey = ProxyKeyLoader.load(Paths.get(channel.getKeystorePath()), channel.getKeyAlias(),
                    channel.getKeystorePassword());
        } finally {
            channel.getKeystorePassword().wipe();
        }

        return proxyKey;
    }

    private static String newTraceId() {
        return UUID.randomUUID().toString();
    }
}

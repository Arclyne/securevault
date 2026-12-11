package mx.uv.fei.securevault.proxy;


import java.io.IOException;
import java.security.GeneralSecurityException;
import java.time.Clock;

import mx.uv.fei.securevault.proxy.config.ConfigException;
import mx.uv.fei.securevault.proxy.config.ProxyConfig;
import mx.uv.fei.securevault.proxy.config.ProxyConfigLoader;
import mx.uv.fei.securevault.proxy.listener.ClientListener;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class Main {

    private static final Logger log = LoggerFactory.getLogger(Main.class);
    private static final String DEFAULT_CONFIG_FILE = "config.properties";
    private static final int EXIT_INVALID_CONFIG = 1;
    private static final int EXIT_STARTUP_FAILED = 3;
    private static final String INVALID_CONFIG_LOG = "Invalid configuration";
    private static final String STARTUP_FAILED_LOG = "Could not start the proxy";
    private static final String CORE_TARGET_LOG = "Forwarding to the Core at {}:{}";
    private static final String SHUTDOWN_THREAD_NAME = "proxy-shutdown";

    private Main() {
    }

    public static void main(String[] args) {
        String configPath = args.length > 0 ? args[0] : DEFAULT_CONFIG_FILE;
        try {
            ProxyConfig config = ProxyConfigLoader.load(configPath);
            ClientListener listener = ProxyAssembler.assemble(config, Clock.systemUTC());
            Runtime.getRuntime().addShutdownHook(new Thread(listener::stop, SHUTDOWN_THREAD_NAME));
            log.info(CORE_TARGET_LOG, config.getCoreHost(), config.getCorePort());
            listener.serve();
        } catch (ConfigException e) {
            log.error(INVALID_CONFIG_LOG, e);
            System.exit(EXIT_INVALID_CONFIG);
        } catch (IOException | GeneralSecurityException e) {
            log.error(STARTUP_FAILED_LOG, e);
            System.exit(EXIT_STARTUP_FAILED);
        }
    }
}

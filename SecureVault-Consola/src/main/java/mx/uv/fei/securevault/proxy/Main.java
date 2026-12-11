package mx.uv.fei.securevault.proxy;


import java.io.IOException;
import java.security.GeneralSecurityException;

import mx.uv.fei.securevault.proxy.config.ConfigException;
import mx.uv.fei.securevault.proxy.config.ProxyConfig;
import mx.uv.fei.securevault.proxy.config.ProxyConfigLoader;
import mx.uv.fei.securevault.proxy.forwarding.CoreForwarderFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class Main {

    private static final Logger log = LoggerFactory.getLogger(Main.class);
    private static final String DEFAULT_CONFIG_FILE = "config.properties";
    private static final int EXIT_INVALID_CONFIG = 1;
    private static final int EXIT_TLS_UNAVAILABLE = 3;
    private static final String INVALID_CONFIG_LOG = "Invalid configuration";
    private static final String TLS_UNAVAILABLE_LOG = "Could not prepare TLS towards the Core";
    private static final String CONFIGURATION_LOADED_LOG =
            "Configuration and trust store loaded; Core expected at {}:{} (not contacted yet)";

    private Main() {
    }

    public static void main(String[] args) {
        String configPath = args.length > 0 ? args[0] : DEFAULT_CONFIG_FILE;
        try {
            ProxyConfig config = ProxyConfigLoader.load(configPath);
            CoreForwarderFactory.create(config);
            log.info(CONFIGURATION_LOADED_LOG, config.getCoreHost(), config.getCorePort());
        } catch (ConfigException e) {
            log.error(INVALID_CONFIG_LOG, e);
            System.exit(EXIT_INVALID_CONFIG);
        } catch (IOException | GeneralSecurityException e) {
            log.error(TLS_UNAVAILABLE_LOG, e);
            System.exit(EXIT_TLS_UNAVAILABLE);
        }
    }
}

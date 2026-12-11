package mx.uv.fei.securevault.client;

import java.io.IOException;
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;

import javafx.application.Application;
import javafx.application.Platform;
import javafx.scene.control.Alert;
import javafx.stage.Stage;
import mx.uv.fei.securevault.client.navigation.ViewNavigator;
import mx.uv.fei.securevault.client.network.CoreConnection;
import mx.uv.fei.securevault.client.network.ProxyClientFactory;
import mx.uv.fei.securevault.client.network.ProxySettingsLoader;
import mx.uv.fei.securevault.client.service.AuditService;
import mx.uv.fei.securevault.client.service.AuthorizerService;
import mx.uv.fei.securevault.client.service.OrderService;
import mx.uv.fei.securevault.client.service.SessionService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public class ClientApplication extends Application {

    private static final Logger log = LoggerFactory.getLogger(ClientApplication.class);
    private static final String CONFIG_PROPERTY = "securevault.client.config";
    private static final String DEFAULT_CONFIG = "client.properties";
    private static final String START_FAILED_LOG = "The client could not prepare the proxy connection";
    private static final String START_FAILED_MESSAGE = "No se pudo preparar la conexión con el proxy: ";

    private ViewNavigator navigator;

    @Override
    public void start(Stage primaryStage) {
        String configFile = System.getProperty(CONFIG_PROPERTY, DEFAULT_CONFIG);
        try {
            CoreConnection connection = new CoreConnection(
                    ProxyClientFactory.create(ProxySettingsLoader.load(Paths.get(configFile))));
            navigator = new ViewNavigator(primaryStage, new SessionService(connection),
                    new OrderService(connection), new AuthorizerService(connection), new AuditService(connection));
            navigator.showLogin();
            primaryStage.show();
        } catch (IOException | GeneralSecurityException | InvalidPathException e) {
            log.error(START_FAILED_LOG, e);
            new Alert(Alert.AlertType.ERROR, START_FAILED_MESSAGE + e.getMessage()).showAndWait();
            Platform.exit();
        }
    }

    @Override
    public void stop() {
        if (navigator != null) {
            navigator.endSessionNow();
        }
    }

    public static void main(String[] args) {
        launch(args);
    }
}

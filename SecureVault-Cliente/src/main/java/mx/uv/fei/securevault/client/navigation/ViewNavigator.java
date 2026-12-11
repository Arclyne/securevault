package mx.uv.fei.securevault.client.navigation;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URL;
import java.util.HashMap;
import java.util.Map;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;
import mx.uv.fei.securevault.client.controller.AuditorController;
import mx.uv.fei.securevault.client.controller.AuthorizerController;
import mx.uv.fei.securevault.client.controller.LoginController;
import mx.uv.fei.securevault.client.controller.OperatorController;
import mx.uv.fei.securevault.client.domain.Role;
import mx.uv.fei.securevault.client.session.UserSession;


public class ViewNavigator {

    private static final String VIEW_FOLDER = "/mx/uv/fei/securevault/client/view/";

    private final Stage stage;
    private final Map<Role, View> homeViews = new HashMap<>();
    private UserSession currentSession;

    public ViewNavigator(Stage stage) {
        this.stage = stage;
        homeViews.put(Role.OPERATOR, View.OPERATOR);
        homeViews.put(Role.AUTHORIZER, View.AUTHORIZER);
        homeViews.put(Role.AUDITOR, View.AUDITOR);
    }

    public void showLogin() {
        currentSession = null;
        showView(View.LOGIN);
    }

    public void startSession(UserSession session) {
        currentSession = session;
        showView(homeViews.get(session.getRole()));
    }

    private void showView(View view) {
        URL viewLocation = getClass().getResource(VIEW_FOLDER + view.getFileName());
        FXMLLoader loader = new FXMLLoader(viewLocation);
        loader.setControllerFactory(this::createController);
        try {
            Parent root = loader.load();
            stage.setScene(new Scene(root));
            stage.setTitle(view.getTitle());
            stage.centerOnScreen();
        } catch (IOException e) {
            throw new UncheckedIOException("No se pudo cargar " + view.getFileName(), e);
        }
    }

    private Object createController(Class<?> controllerClass) {
        Object controller;
        if (controllerClass == LoginController.class) {
            controller = new LoginController(this);
        } else if (controllerClass == OperatorController.class) {
            controller = new OperatorController(this, currentSession);
        } else if (controllerClass == AuthorizerController.class) {
            controller = new AuthorizerController(this, currentSession);
        } else if (controllerClass == AuditorController.class) {
            controller = new AuditorController(this, currentSession);
        } else {
            throw new IllegalStateException("Controlador sin registrar: " + controllerClass.getName());
        }
        return controller;
    }
}
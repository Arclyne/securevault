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
import mx.uv.fei.securevault.client.controller.MfaController;
import mx.uv.fei.securevault.client.controller.OperatorController;
import mx.uv.fei.securevault.client.domain.Role;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.service.AuditService;
import mx.uv.fei.securevault.client.service.AuthorizerService;
import mx.uv.fei.securevault.client.service.OrderService;
import mx.uv.fei.securevault.client.service.SessionService;
import mx.uv.fei.securevault.client.session.PendingLogin;
import mx.uv.fei.securevault.client.session.UserSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public class ViewNavigator {

    private static final Logger log = LoggerFactory.getLogger(ViewNavigator.class);
    private static final String VIEW_FOLDER = "/mx/uv/fei/securevault/client/view/";
    private static final String VIEW_NOT_LOADED_MESSAGE = "No se pudo cargar ";
    private static final String UNKNOWN_CONTROLLER_MESSAGE = "Controlador sin registrar: ";
    private static final String LOGOUT_FAILED_MESSAGE = "The session could not be closed on the server";

    private final Stage stage;
    private final SessionService sessionService;
    private final OrderService orderService;
    private final AuthorizerService authorizerService;
    private final AuditService auditService;
    private final Map<Role, View> homeViews = new HashMap<>();
    private UserSession currentSession;
    private PendingLogin pendingLogin;
    private String loginNotice = "";

    public ViewNavigator(Stage stage, SessionService sessionService, OrderService orderService,
            AuthorizerService authorizerService, AuditService auditService) {
        this.stage = stage;
        this.sessionService = sessionService;
        this.orderService = orderService;
        this.authorizerService = authorizerService;
        this.auditService = auditService;
        homeViews.put(Role.OPERATOR, View.OPERATOR);
        homeViews.put(Role.AUTHORIZER, View.AUTHORIZER);
        homeViews.put(Role.AUDITOR, View.AUDITOR);
    }

    public void showLogin() {
        showLogin("");
    }

    public void showLogin(String notice) {
        currentSession = null;
        loginNotice = notice;
        discardPendingLogin();
        showView(View.LOGIN);
    }

    public void showMfa(PendingLogin login) {
        discardPendingLogin();
        pendingLogin = login;
        showView(View.MFA);
    }

    public void startSession(UserSession session) {
        discardPendingLogin();
        currentSession = session;
        showView(homeViews.get(session.getRole()));
    }

    public void endSession() {
        endSession("");
    }

    public void endSession(String notice) {
        UserSession closing = currentSession;
        if (closing != null) {
            BackgroundWork.run(() -> closeOnServer(closing), done -> showLogin(notice), e -> showLogin(notice));
        } else {
            showLogin(notice);
        }
    }

    public void endSessionNow() {
        if (currentSession != null) {
            try {
                closeOnServer(currentSession);
            } catch (ServerCallException e) {
                log.warn(LOGOUT_FAILED_MESSAGE, e);
            }
            currentSession = null;
        }
    }

    private Boolean closeOnServer(UserSession session) throws ServerCallException {
        sessionService.logOut(session);

        return Boolean.TRUE;
    }

    private void discardPendingLogin() {
        if (pendingLogin != null) {
            pendingLogin.close();
            pendingLogin = null;
        }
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
            throw new UncheckedIOException(VIEW_NOT_LOADED_MESSAGE + view.getFileName(), e);
        }
    }

    private Object createController(Class<?> controllerClass) {
        Object controller;
        if (controllerClass == LoginController.class) {
            controller = new LoginController(this, loginNotice);
        } else if (controllerClass == MfaController.class) {
            controller = new MfaController(this, pendingLogin, sessionService);
        } else if (controllerClass == OperatorController.class) {
            controller = new OperatorController(this, currentSession, orderService);
        } else if (controllerClass == AuthorizerController.class) {
            controller = new AuthorizerController(this, currentSession, authorizerService);
        } else if (controllerClass == AuditorController.class) {
            controller = new AuditorController(this, currentSession, auditService);
        } else {
            throw new IllegalStateException(UNKNOWN_CONTROLLER_MESSAGE + controllerClass.getName());
        }

        return controller;
    }
}

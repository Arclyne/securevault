package mx.uv.fei.securevault.client.controller;

import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableView;
import mx.uv.fei.securevault.client.navigation.ViewNavigator;
import mx.uv.fei.securevault.client.session.UserSession;


public class AuditorController {

    private final ViewNavigator navigator;
    private final UserSession session;

    @FXML
    private Label sessionUserLabel;
    @FXML
    private Button logOutButton;
    @FXML
    private Button verifyIntegrityButton;
    @FXML
    private Button refreshAuditLogButton;
    @FXML
    private Label integrityResultLabel;
    @FXML
    private TableView<?> auditLogTableView;
    @FXML
    private TableView<?> auditedOrdersTableView;

    public AuditorController(ViewNavigator navigator, UserSession session) {
        this.navigator = navigator;
        this.session = session;
    }

    @FXML
    private void initialize() {
        sessionUserLabel.setText(session.getSummary());
    }

    @FXML
    private void logOut() {
        navigator.endSession();
    }

    @FXML
    private void verifyIntegrity() {
    }

    @FXML
    private void refreshAuditLog() {
    }
}

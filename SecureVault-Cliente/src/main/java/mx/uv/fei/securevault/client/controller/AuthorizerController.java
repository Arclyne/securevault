package mx.uv.fei.securevault.client.controller;

import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import mx.uv.fei.securevault.client.navigation.ViewNavigator;
import mx.uv.fei.securevault.client.session.UserSession;


public class AuthorizerController {

    private final ViewNavigator navigator;
    private final UserSession session;

    @FXML
    private Label sessionUserLabel;
    @FXML
    private Button logOutButton;
    @FXML
    private TableView<?> pendingOrdersTableView;
    @FXML
    private Button refreshPendingOrdersButton;
    @FXML
    private Label folioLabel;
    @FXML
    private Label requesterLabel;
    @FXML
    private Label amountLabel;
    @FXML
    private Label beneficiaryLabel;
    @FXML
    private TextArea descriptionTextArea;
    @FXML
    private Label documentNameLabel;
    @FXML
    private Button openDocumentButton;
    @FXML
    private Label documentHashLabel;
    @FXML
    private Label requesterSignatureLabel;
    @FXML
    private Button rejectOrderButton;
    @FXML
    private Button approveOrderButton;
    @FXML
    private Label statusLabel;

    public AuthorizerController(ViewNavigator navigator, UserSession session) {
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
    private void refreshPendingOrders() {
    }

    @FXML
    private void openSupportingDocument() {
    }

    @FXML
    private void rejectOrder() {
    }

    @FXML
    private void approveOrder() {
    }
}

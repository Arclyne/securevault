package mx.uv.fei.securevault.client.controller;

import java.io.File;
import java.io.IOException;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import mx.uv.fei.securevault.client.crypto.Sha256Hasher;
import mx.uv.fei.securevault.client.domain.Amount;
import mx.uv.fei.securevault.client.domain.Beneficiary;
import mx.uv.fei.securevault.client.domain.Description;
import mx.uv.fei.securevault.client.domain.SupportingDocument;
import mx.uv.fei.securevault.client.navigation.ViewNavigator;
import mx.uv.fei.securevault.client.session.UserSession;


public class OperatorController {

    private static final String NO_DOCUMENT_TEXT = "Ningún archivo elegido";
    private static final String NO_HASH_TEXT = "—";

    private final ViewNavigator navigator;
    private final UserSession session;
    private SupportingDocument selectedDocument;

    @FXML
    private Label sessionUserLabel;
    @FXML
    private Button logOutButton;
    @FXML
    private TextField amountTextField;
    @FXML
    private TextField beneficiaryTextField;
    @FXML
    private TextArea descriptionTextArea;
    @FXML
    private Button selectDocumentButton;
    @FXML
    private Label documentNameLabel;
    @FXML
    private Label documentHashLabel;
    @FXML
    private Button clearFormButton;
    @FXML
    private Button signAndSendOrderButton;
    @FXML
    private Label statusLabel;
    @FXML
    private TableView<?> requesterOrdersTableView;
    @FXML
    private Button refreshOrdersButton;

    public OperatorController(ViewNavigator navigator, UserSession session) {
        this.navigator = navigator;
        this.session = session;
    }

    @FXML
    private void initialize() {
        sessionUserLabel.setText(session.getSummary());
    }

    @FXML
    private void logOut() {
        navigator.showLogin();
    }

    @FXML
    private void selectSupportingDocument() {
        File chosenFile = createDocumentChooser().showOpenDialog(getWindow());
        if (chosenFile != null) {
            loadDocument(chosenFile);
        }
    }

    private FileChooser createDocumentChooser() {
        FileChooser documentChooser = new FileChooser();
        documentChooser.setTitle("Elegir documento de respaldo");
        documentChooser.getExtensionFilters().add(new FileChooser.ExtensionFilter(
                "PDF o imagen (*.pdf, *.jpg, *.jpeg, *.png)", "*.pdf", "*.jpg", "*.jpeg", "*.png"));
        return documentChooser;
    }

    private void loadDocument(File chosenFile) {
        try {
            selectedDocument = SupportingDocument.fromFile(chosenFile);
            documentNameLabel.setText(selectedDocument.getFileName());
            documentHashLabel.setText(Sha256Hasher.hashToHex(selectedDocument.getContent()));
            statusLabel.setText("");
        } catch (IllegalArgumentException e) {
            clearDocument();
            statusLabel.setText(e.getMessage());
        } catch (IOException e) {
            clearDocument();
            statusLabel.setText("No se pudo leer el archivo. Intenta con otro.");
        }
    }

    @FXML
    private void clearOrderForm() {
        amountTextField.clear();
        beneficiaryTextField.clear();
        descriptionTextArea.clear();
        clearDocument();
        statusLabel.setText("");
    }

    private void clearDocument() {
        selectedDocument = null;
        documentNameLabel.setText(NO_DOCUMENT_TEXT);
        documentHashLabel.setText(NO_HASH_TEXT);
    }

    @FXML
    private void signAndSendOrder() {
        try {
            Amount amount = new Amount(amountTextField.getText().trim());
            Beneficiary beneficiary = new Beneficiary(beneficiaryTextField.getText().trim());
            Description description = new Description(descriptionTextArea.getText().trim());
            requireSelectedDocument();
            statusLabel.setText("Orden válida. La firma y el envío se agregarán más adelante.");
        } catch (IllegalArgumentException e) {
            statusLabel.setText(e.getMessage());
        }
    }

    private void requireSelectedDocument() {
        if (selectedDocument == null) {
            throw new IllegalArgumentException("Elige el documento de respaldo");
        }
    }

    private Window getWindow() {
        return selectDocumentButton.getScene().getWindow();
    }

    @FXML
    private void refreshOrders() {
    }
}
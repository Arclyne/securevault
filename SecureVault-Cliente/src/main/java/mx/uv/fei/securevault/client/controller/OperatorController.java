package mx.uv.fei.securevault.client.controller;

import java.io.File;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Optional;
import java.util.UUID;
import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import mx.uv.fei.securevault.client.crypto.DigitalSigner;
import mx.uv.fei.securevault.client.crypto.Sha256Hasher;
import mx.uv.fei.securevault.client.crypto.UserKeyStore;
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
        navigator.endSession();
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
            signOrder(buildSignedText(amount, beneficiary, description));
        } catch (IllegalArgumentException e) {
            statusLabel.setText(e.getMessage());
        }
    }

    private String buildSignedText(Amount amount, Beneficiary beneficiary, Description description) {
        return UUID.randomUUID() + "|"
                + amount.getValue().toPlainString() + "|"
                + beneficiary.getValue() + "|"
                + description.getValue() + "|"
                + Sha256Hasher.hashToHex(selectedDocument.getContent());
    }

    private void signOrder(String signedText) {
        char[] keyStorePassword = askKeyStorePassword();
        try {
            PrivateKey privateKey = UserKeyStore.loadPrivateKey(session.getUsername(), keyStorePassword);
            PublicKey publicKey = UserKeyStore.loadPublicKey(session.getUsername(), keyStorePassword);
            byte[] signature = DigitalSigner.sign(signedText, privateKey);
            boolean isValid = DigitalSigner.verify(signedText, signature, publicKey);
            statusLabel.setText(isValid
                    ? "Orden firmada (" + signature.length + " bytes). La firma se verificó correctamente."
                    : "La firma no coincide con la orden.");
        } catch (IOException e) {
            statusLabel.setText("No se pudo abrir tu llave. Revisa la contraseña.");
        } catch (GeneralSecurityException e) {
            statusLabel.setText("No se pudo firmar la orden.");
        } finally {
            Arrays.fill(keyStorePassword, '\0');
        }
    }

    private char[] askKeyStorePassword() {
        PasswordField keyStorePasswordField = new PasswordField();
        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.setTitle("Firmar orden");
        dialog.setHeaderText("Escribe la contraseña de tu llave para firmar la orden");
        dialog.getDialogPane().setContent(keyStorePasswordField);
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        Optional<ButtonType> pressedButton = dialog.showAndWait();
        char[] typedPassword = PasswordFieldReader.readAndClear(keyStorePasswordField);
        if (!pressedButton.isPresent() || pressedButton.get() != ButtonType.OK) {
            Arrays.fill(typedPassword, '\0');
            throw new IllegalArgumentException("Firma cancelada");
        }
        return typedPassword;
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
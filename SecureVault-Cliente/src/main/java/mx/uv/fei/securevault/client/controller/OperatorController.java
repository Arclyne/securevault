package mx.uv.fei.securevault.client.controller;

import java.io.File;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;

import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.beans.value.ObservableValue;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import mx.uv.fei.securevault.client.crypto.DigitalSigner;
import mx.uv.fei.securevault.client.crypto.Sha256Hasher;
import mx.uv.fei.securevault.client.crypto.UserKeyStore;
import mx.uv.fei.securevault.client.domain.Amount;
import mx.uv.fei.securevault.client.domain.Beneficiary;
import mx.uv.fei.securevault.client.domain.Description;
import mx.uv.fei.securevault.client.domain.OrderContent;
import mx.uv.fei.securevault.client.domain.SentOrder;
import mx.uv.fei.securevault.client.domain.SupportingDocument;
import mx.uv.fei.securevault.client.navigation.BackgroundWork;
import mx.uv.fei.securevault.client.navigation.ViewNavigator;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.service.OrderService;
import mx.uv.fei.securevault.client.session.UserSession;


public class OperatorController {

    private static final String NO_DOCUMENT_TEXT = "Ningún archivo elegido";
    private static final String NO_HASH_TEXT = "—";
    private static final String SENDING_TEXT = "Enviando la orden...";
    private static final String SENT_TEXT = "Orden enviada. Folio: ";
    private static final String KEY_NOT_OPENED_TEXT = "No se pudo abrir tu llave. Revisa la contraseña.";
    private static final String NOT_SIGNED_TEXT = "No se pudo firmar la orden.";
    private static final String SESSION_EXPIRED_TEXT = "Tu sesión ya no es válida. Inicia sesión otra vez.";
    private static final int SESSION_REJECTED_CODE = 100;
    private static final DateTimeFormatter SENT_AT_FORMAT = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final Map<Integer, String> REJECTION_TEXTS = new HashMap<>();

    static {
        REJECTION_TEXTS.put(200, "Tu usuario no puede crear órdenes.");
        REJECTION_TEXTS.put(300, "El servidor rechazó un dato de la orden. Revisa los campos.");
        REJECTION_TEXTS.put(400, "La firma no coincide con la llave registrada de tu usuario.");
        REJECTION_TEXTS.put(500, "El servidor no pudo guardar la orden. Revisa que tu llave pública esté cargada.");
    }

    private final ViewNavigator navigator;
    private final UserSession session;
    private final OrderService orderService;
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
    private TableView<SentOrder> requesterOrdersTableView;
    @FXML
    private TableColumn<SentOrder, String> folioTableColumn;
    @FXML
    private TableColumn<SentOrder, String> amountTableColumn;
    @FXML
    private TableColumn<SentOrder, String> beneficiaryTableColumn;
    @FXML
    private TableColumn<SentOrder, String> sentAtTableColumn;

    public OperatorController(ViewNavigator navigator, UserSession session, OrderService orderService) {
        this.navigator = navigator;
        this.session = session;
        this.orderService = orderService;
    }

    @FXML
    private void initialize() {
        sessionUserLabel.setText(session.getSummary());
        showColumn(folioTableColumn, SentOrder::getFolio);
        showColumn(amountTableColumn, SentOrder::getAmount);
        showColumn(beneficiaryTableColumn, SentOrder::getBeneficiary);
        showColumn(sentAtTableColumn, SentOrder::getSentAt);
    }

    private static void showColumn(TableColumn<SentOrder, String> column, Function<SentOrder, String> value) {
        column.setCellValueFactory(cell -> textOf(value.apply(cell.getValue())));
    }

    private static ObservableValue<String> textOf(String value) {
        return new ReadOnlyStringWrapper(value);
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
            OrderContent content = readOrderContent();
            sendOrder(content, signOrder(content));
        } catch (IllegalArgumentException | IllegalStateException e) {
            statusLabel.setText(e.getMessage());
        } catch (IOException e) {
            statusLabel.setText(KEY_NOT_OPENED_TEXT);
        } catch (GeneralSecurityException e) {
            statusLabel.setText(NOT_SIGNED_TEXT);
        }
    }

    private OrderContent readOrderContent() {
        Amount amount = new Amount(amountTextField.getText().trim());
        Beneficiary beneficiary = new Beneficiary(beneficiaryTextField.getText());
        Description description = new Description(descriptionTextArea.getText());
        if (selectedDocument == null) {
            throw new IllegalArgumentException("Elige el documento de respaldo");
        }

        return new OrderContent(UUID.randomUUID().toString(), amount, beneficiary, description, selectedDocument);
    }

    private byte[] signOrder(OrderContent content) throws IOException, GeneralSecurityException {
        char[] keyStorePassword = askKeyStorePassword();
        try {
            PrivateKey privateKey = UserKeyStore.loadPrivateKey(session.getUsername(), keyStorePassword);
            return DigitalSigner.sign(content.toSignedText(), privateKey);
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

    private void sendOrder(OrderContent content, byte[] signature) {
        setFormDisabled(true);
        statusLabel.setText(SENDING_TEXT);
        BackgroundWork.run(() -> orderService.createOrder(session, content, signature),
                folio -> orderAccepted(content), this::orderRejected);
    }

    private void orderAccepted(OrderContent content) {
        requesterOrdersTableView.getItems().add(0, new SentOrder(content.getFolio(), content.getAmountText(),
                content.getBeneficiary(), LocalTime.now().format(SENT_AT_FORMAT)));
        clearOrderForm();
        setFormDisabled(false);
        statusLabel.setText(SENT_TEXT + content.getFolio());
    }

    private void orderRejected(ServerCallException failure) {
        if (failure.getCode() == SESSION_REJECTED_CODE) {
            navigator.showLogin(SESSION_EXPIRED_TEXT);
        } else {
            setFormDisabled(false);
            statusLabel.setText(REJECTION_TEXTS.getOrDefault(failure.getCode(), failure.getMessage()));
        }
    }

    private void setFormDisabled(boolean disabled) {
        signAndSendOrderButton.setDisable(disabled);
        clearFormButton.setDisable(disabled);
        selectDocumentButton.setDisable(disabled);
    }

    private Window getWindow() {
        return selectDocumentButton.getScene().getWindow();
    }
}

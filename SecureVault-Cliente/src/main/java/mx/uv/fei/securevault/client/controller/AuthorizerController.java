package mx.uv.fei.securevault.client.controller;

import java.io.File;
import java.io.IOException;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.StringJoiner;
import java.util.function.Function;

import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.stage.DirectoryChooser;
import mx.uv.fei.securevault.client.crypto.RequesterSignatureCheck;
import mx.uv.fei.securevault.client.crypto.SignatureVerdict;
import mx.uv.fei.securevault.client.domain.OrderDetail;
import mx.uv.fei.securevault.client.domain.PendingOrder;
import mx.uv.fei.securevault.client.domain.PendingOrderList;
import mx.uv.fei.securevault.client.domain.ReceivedDocument;
import mx.uv.fei.securevault.client.navigation.BackgroundWork;
import mx.uv.fei.securevault.client.navigation.ViewNavigator;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.service.AuthorizerService;
import mx.uv.fei.securevault.client.session.UserSession;
import mx.uv.fei.securevault.client.storage.DocumentExporter;


public class AuthorizerController {

    private static final String EMPTY_TEXT = "—";
    private static final String NOT_VERIFIED_TEXT = "Sin verificar";
    private static final String LOADING_LIST_TEXT = "Buscando órdenes pendientes...";
    private static final String LOADING_ORDER_TEXT = "Abriendo la orden...";
    private static final String LIST_READY_TEXT = "Órdenes pendientes: ";
    private static final String SKIPPED_TEXT = ". Omitidas por alteración: ";
    private static final String NOT_PENDING_TEXT = "La orden ya no está pendiente: ";
    private static final String NOT_TRUSTED_TEXT = "No se puede decidir: la firma del solicitante no se verificó.";
    private static final String SESSION_EXPIRED_TEXT = "Tu sesión ya no es válida. Inicia sesión otra vez.";
    private static final String SAVED_TEXT = "Documentos guardados en ";
    private static final String NOT_SAVED_TEXT = "No se pudo guardar. ¿Ya existe un archivo con ese nombre?";
    private static final String CHOOSE_FOLDER_TITLE = "Elegir carpeta para guardar los documentos";
    private static final String HASH_SEPARATOR = "\n";
    private static final String NAME_SEPARATOR = ", ";
    private static final int SESSION_REJECTED_CODE = 100;
    private static final int PERMISSION_DENIED_CODE = 200;
    private static final int INVALID_INPUT_CODE = 300;
    private static final int INTEGRITY_FAILURE_CODE = 400;
    private static final int SERVER_FAILURE_CODE = 500;
    private static final Map<Integer, String> REJECTION_TEXTS = rejectionTexts();

    private final ViewNavigator navigator;
    private final UserSession session;
    private final AuthorizerService authorizerService;
    private OrderDetail shownOrder;
    private SignatureVerdict shownVerdict;

    @FXML
    private Label sessionUserLabel;
    @FXML
    private Button logOutButton;
    @FXML
    private TableView<PendingOrder> pendingOrdersTableView;
    @FXML
    private TableColumn<PendingOrder, String> folioTableColumn;
    @FXML
    private TableColumn<PendingOrder, String> requesterTableColumn;
    @FXML
    private TableColumn<PendingOrder, String> amountTableColumn;
    @FXML
    private TableColumn<PendingOrder, String> createdAtTableColumn;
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

    public AuthorizerController(ViewNavigator navigator, UserSession session, AuthorizerService authorizerService) {
        this.navigator = navigator;
        this.session = session;
        this.authorizerService = authorizerService;
    }

    private static Map<Integer, String> rejectionTexts() {
        Map<Integer, String> texts = new HashMap<>();
        texts.put(PERMISSION_DENIED_CODE, "Tu usuario no puede decidir esta orden.");
        texts.put(INVALID_INPUT_CODE, "La orden ya no existe o ya no está pendiente. Actualiza la lista.");
        texts.put(INTEGRITY_FAILURE_CODE, "La orden no pasó la revisión de integridad del servidor.");
        texts.put(SERVER_FAILURE_CODE, "El servidor no pudo completar la petición. Intenta más tarde.");

        return Collections.unmodifiableMap(texts);
    }

    @FXML
    private void initialize() {
        sessionUserLabel.setText(session.getSummary());
        showColumn(folioTableColumn, PendingOrder::getFolio);
        showColumn(requesterTableColumn, PendingOrder::getRequester);
        showColumn(amountTableColumn, PendingOrder::getAmount);
        showColumn(createdAtTableColumn, order -> TimestampText.localOf(order.getCreatedAt()));
        pendingOrdersTableView.getSelectionModel().selectedItemProperty().addListener(
                (observable, previous, selected) -> orderSelected(selected));
        clearDetail();
        refreshPendingOrders();
    }

    private static void showColumn(TableColumn<PendingOrder, String> column, Function<PendingOrder, String> value) {
        column.setCellValueFactory(cell -> new ReadOnlyStringWrapper(value.apply(cell.getValue())));
    }

    @FXML
    private void logOut() {
        navigator.endSession();
    }

    @FXML
    private void refreshPendingOrders() {
        setBusy(true);
        statusLabel.setText(LOADING_LIST_TEXT);
        BackgroundWork.run(() -> authorizerService.listPendingOrders(session), this::showPendingOrders,
                this::requestFailed);
    }

    private void showPendingOrders(PendingOrderList list) {
        setBusy(false);
        clearDetail();
        pendingOrdersTableView.getItems().setAll(list.getOrders());
        String text = LIST_READY_TEXT + list.getOrders().size();
        if (list.getSkipped() > 0) {
            text += SKIPPED_TEXT + list.getSkipped();
        }
        statusLabel.setText(text);
    }

    private void orderSelected(PendingOrder selected) {
        clearDetail();
        if (selected != null) {
            setBusy(true);
            statusLabel.setText(LOADING_ORDER_TEXT);
            BackgroundWork.run(() -> authorizerService.getOrder(session, selected.getFolio()), this::showOrder,
                    this::requestFailed);
        }
    }

    private void showOrder(OrderDetail order) {
        setBusy(false);
        shownOrder = order;
        shownVerdict = RequesterSignatureCheck.verify(order);
        folioLabel.setText(order.getFolio());
        requesterLabel.setText(order.getRequester());
        amountLabel.setText(order.getAmount());
        beneficiaryLabel.setText(order.getBeneficiary());
        descriptionTextArea.setText(order.getDescription());
        documentNameLabel.setText(joinedNames(order));
        documentHashLabel.setText(joinedHashes(order));
        requesterSignatureLabel.setText(shownVerdict.getDisplayText());
        openDocumentButton.setDisable(false);
        statusLabel.setText(decisionHintFor(order, shownVerdict));
    }

    private static String joinedNames(OrderDetail order) {
        StringJoiner names = new StringJoiner(NAME_SEPARATOR);
        for (ReceivedDocument document : order.getDocuments()) {
            names.add(document.getName());
        }

        return names.toString();
    }

    private static String joinedHashes(OrderDetail order) {
        StringJoiner hashes = new StringJoiner(HASH_SEPARATOR);
        for (ReceivedDocument document : order.getDocuments()) {
            hashes.add(document.getHash());
        }

        return hashes.toString();
    }

    private static String decisionHintFor(OrderDetail order, SignatureVerdict verdict) {
        String hint = "";
        if (!order.isPending()) {
            hint = NOT_PENDING_TEXT + order.getStatus();
        } else if (verdict != SignatureVerdict.VALID) {
            hint = NOT_TRUSTED_TEXT;
        }

        return hint;
    }

    @FXML
    private void openSupportingDocument() {
        File folder = createFolderChooser().showDialog(openDocumentButton.getScene().getWindow());
        if (folder != null && shownOrder != null) {
            exportDocuments(folder);
        }
    }

    private static DirectoryChooser createFolderChooser() {
        DirectoryChooser chooser = new DirectoryChooser();
        chooser.setTitle(CHOOSE_FOLDER_TITLE);

        return chooser;
    }

    private void exportDocuments(File folder) {
        try {
            for (ReceivedDocument document : shownOrder.getDocuments()) {
                DocumentExporter.export(document, folder.toPath());
            }
            statusLabel.setText(SAVED_TEXT + folder.getAbsolutePath());
        } catch (IllegalArgumentException e) {
            statusLabel.setText(e.getMessage());
        } catch (IOException e) {
            statusLabel.setText(NOT_SAVED_TEXT);
        }
    }

    @FXML
    private void rejectOrder() {
    }

    @FXML
    private void approveOrder() {
    }

    private void requestFailed(ServerCallException failure) {
        setBusy(false);
        if (failure.getCode() == SESSION_REJECTED_CODE) {
            navigator.showLogin(SESSION_EXPIRED_TEXT);
        } else {
            statusLabel.setText(REJECTION_TEXTS.getOrDefault(failure.getCode(), failure.getMessage()));
        }
    }

    private void clearDetail() {
        shownOrder = null;
        shownVerdict = null;
        folioLabel.setText(EMPTY_TEXT);
        requesterLabel.setText(EMPTY_TEXT);
        amountLabel.setText(EMPTY_TEXT);
        beneficiaryLabel.setText(EMPTY_TEXT);
        descriptionTextArea.clear();
        documentNameLabel.setText(EMPTY_TEXT);
        documentHashLabel.setText(EMPTY_TEXT);
        requesterSignatureLabel.setText(NOT_VERIFIED_TEXT);
        openDocumentButton.setDisable(true);
    }

    private void setBusy(boolean busy) {
        refreshPendingOrdersButton.setDisable(busy);
        pendingOrdersTableView.setDisable(busy);
        logOutButton.setDisable(busy);
    }
}

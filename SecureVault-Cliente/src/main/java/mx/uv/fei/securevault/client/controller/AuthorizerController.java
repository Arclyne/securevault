package mx.uv.fei.securevault.client.controller;

import java.io.File;
import java.io.IOException;
import java.nio.file.NoSuchFileException;
import java.security.GeneralSecurityException;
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
import mx.uv.fei.securevault.client.domain.Decision;
import mx.uv.fei.securevault.client.domain.OrderDetail;
import mx.uv.fei.securevault.client.domain.PendingOrder;
import mx.uv.fei.securevault.client.domain.PendingOrderList;
import mx.uv.fei.securevault.client.domain.ReceivedDocument;
import mx.uv.fei.securevault.client.domain.ReviewedOrder;
import mx.uv.fei.securevault.client.domain.SignedDecision;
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
    private static final String OWN_ORDER_TEXT = "No puedes decidir una orden que tú creaste.";
    private static final String SENDING_DECISION_TEXT = "Enviando el dictamen...";
    private static final String DECIDED_TEXT = "Orden %s %s. ";
    private static final String RETRY_CODE_TEXT =
            "El servidor no aceptó el código. Intenta otra vez con un código nuevo.";
    private static final String KEY_NOT_OPENED_TEXT = "No se pudo abrir tu llave. Revisa la contraseña.";
    private static final String KEY_MISSING_TEXT = "No se encontró tu archivo de llave en la carpeta .securevault.";
    private static final String KEY_INCOMPLETE_TEXT = "Tu archivo de llave no tiene la llave de tu usuario.";
    private static final String NOT_SIGNED_TEXT = "No se pudo firmar el dictamen.";
    private static final int MAX_REJECTED_CODES = 2;
    private static final String HASH_SEPARATOR = "\n";
    private static final String NAME_SEPARATOR = ", ";

    private final ViewNavigator navigator;
    private final UserSession session;
    private final AuthorizerService authorizerService;
    private ReviewedOrder shownOrder;
    private String decisionNotice = "";
    private int rejectedCodes;
    private boolean busy;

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
        String text = decisionNotice + LIST_READY_TEXT + list.getOrders().size();
        decisionNotice = "";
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
            BackgroundWork.run(() -> reviewOrder(selected.getFolio()), this::showOrder, this::orderNotLoaded);
        }
    }

    private ReviewedOrder reviewOrder(String folio) throws ServerCallException {
        OrderDetail order = authorizerService.getOrder(session, folio);

        return new ReviewedOrder(order, RequesterSignatureCheck.verify(order));
    }

    private void orderNotLoaded(ServerCallException failure) {
        requestFailed(failure);
        pendingOrdersTableView.getSelectionModel().clearSelection();
    }

    private void showOrder(ReviewedOrder reviewed) {
        setBusy(false);
        shownOrder = reviewed;
        OrderDetail order = reviewed.getOrder();
        folioLabel.setText(order.getFolio());
        requesterLabel.setText(order.getRequester());
        amountLabel.setText(order.getAmount());
        beneficiaryLabel.setText(order.getBeneficiary());
        descriptionTextArea.setText(order.getDescription());
        documentNameLabel.setText(joinedNames(order));
        documentHashLabel.setText(joinedHashes(order));
        requesterSignatureLabel.setText(reviewed.getVerdict().getDisplayText());
        openDocumentButton.setDisable(!reviewed.isTrusted());
        statusLabel.setText(decisionHintFor(reviewed));
        refreshDecisionButtons();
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

    private String decisionHintFor(ReviewedOrder reviewed) {
        String hint = "";
        if (!reviewed.isTrusted()) {
            hint = NOT_TRUSTED_TEXT;
        } else if (!reviewed.getOrder().isPending()) {
            hint = NOT_PENDING_TEXT + reviewed.getOrder().getStatus();
        } else if (isOwnOrder(reviewed)) {
            hint = OWN_ORDER_TEXT;
        }

        return hint;
    }

    @FXML
    private void openSupportingDocument() {
        File folder = createFolderChooser().showDialog(openDocumentButton.getScene().getWindow());
        if (folder != null && shownOrder != null && shownOrder.isTrusted()) {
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
            DocumentExporter.exportAll(shownOrder.getOrder().getDocuments(), folder.toPath());
            statusLabel.setText(SAVED_TEXT + folder.getAbsolutePath());
        } catch (IllegalArgumentException e) {
            statusLabel.setText(e.getMessage());
        } catch (IOException e) {
            statusLabel.setText(NOT_SAVED_TEXT);
        }
    }

    private boolean isOwnOrder(ReviewedOrder reviewed) {
        return session.getUsername().equals(reviewed.getOrder().getRequester());
    }

    @FXML
    private void rejectOrder() {
        decide(Decision.REJECT);
    }

    @FXML
    private void approveOrder() {
        decide(Decision.APPROVE);
    }

    private void decide(Decision decision) {
        if (canDecide()) {
            try {
                sendDecision(DecisionPrompt.ask(session, shownOrder.getOrder(), decision));
            } catch (IllegalArgumentException e) {
                statusLabel.setText(e.getMessage());
            } catch (IllegalStateException e) {
                statusLabel.setText(KEY_INCOMPLETE_TEXT);
            } catch (NoSuchFileException e) {
                statusLabel.setText(KEY_MISSING_TEXT);
            } catch (IOException e) {
                statusLabel.setText(KEY_NOT_OPENED_TEXT);
            } catch (GeneralSecurityException e) {
                statusLabel.setText(NOT_SIGNED_TEXT);
            }
        }
    }

    private boolean canDecide() {
        return shownOrder != null && shownOrder.isDecidable() && !isOwnOrder(shownOrder);
    }

    private void sendDecision(PreparedDecision prepared) {
        setBusy(true);
        statusLabel.setText(SENDING_DECISION_TEXT);
        SignedDecision decision = prepared.getDecision();
        BackgroundWork.run(() -> submit(prepared), done -> decisionSaved(decision), this::decisionFailed);
    }

    private Boolean submit(PreparedDecision prepared) throws ServerCallException {
        try (PreparedDecision sending = prepared) {
            authorizerService.decideOrder(session, sending.getDecision(), sending.getTotpCode());
        }

        return Boolean.TRUE;
    }

    private void decisionSaved(SignedDecision decision) {
        rejectedCodes = 0;
        decisionNotice = String.format(DECIDED_TEXT, decision.getFolio(), decision.getDecision().getResultText());
        pendingOrdersTableView.getSelectionModel().clearSelection();
        clearDetail();
        refreshPendingOrders();
        statusLabel.setText(decisionNotice);
    }

    private void decisionFailed(ServerCallException failure) {
        if (failure.getCode() == AuthorizerMessages.SESSION_REJECTED_CODE) {
            codeRejected();
        } else if (AuthorizerMessages.mayHaveBeenSaved(failure)) {
            decisionNotice = AuthorizerMessages.decisionTextFor(failure) + " ";
            pendingOrdersTableView.getSelectionModel().clearSelection();
            clearDetail();
            refreshPendingOrders();
        } else {
            setBusy(false);
            statusLabel.setText(AuthorizerMessages.decisionTextFor(failure));
        }
    }

    private void codeRejected() {
        rejectedCodes++;
        if (rejectedCodes < MAX_REJECTED_CODES) {
            setBusy(false);
            statusLabel.setText(RETRY_CODE_TEXT);
        } else {
            navigator.endSession(SESSION_EXPIRED_TEXT);
        }
    }

    private void requestFailed(ServerCallException failure) {
        setBusy(false);
        if (failure.getCode() == AuthorizerMessages.SESSION_REJECTED_CODE) {
            navigator.showLogin(SESSION_EXPIRED_TEXT);
        } else {
            statusLabel.setText(decisionNotice + AuthorizerMessages.textFor(failure));
        }
        decisionNotice = "";
    }

    private void clearDetail() {
        shownOrder = null;
        folioLabel.setText(EMPTY_TEXT);
        requesterLabel.setText(EMPTY_TEXT);
        amountLabel.setText(EMPTY_TEXT);
        beneficiaryLabel.setText(EMPTY_TEXT);
        descriptionTextArea.clear();
        documentNameLabel.setText(EMPTY_TEXT);
        documentHashLabel.setText(EMPTY_TEXT);
        requesterSignatureLabel.setText(NOT_VERIFIED_TEXT);
        openDocumentButton.setDisable(true);
        refreshDecisionButtons();
    }

    private void refreshDecisionButtons() {
        boolean decidable = canDecide() && !busy;
        rejectOrderButton.setDisable(!decidable);
        approveOrderButton.setDisable(!decidable);
    }

    private void setBusy(boolean busy) {
        this.busy = busy;
        refreshPendingOrdersButton.setDisable(busy);
        pendingOrdersTableView.setDisable(busy);
        logOutButton.setDisable(busy);
        refreshDecisionButtons();
    }
}

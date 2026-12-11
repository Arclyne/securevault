package mx.uv.fei.securevault.client.controller;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.beans.value.ObservableValue;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableRow;
import javafx.scene.control.TableView;
import mx.uv.fei.securevault.client.domain.AuditEntry;
import mx.uv.fei.securevault.client.domain.AuditedOrder;
import mx.uv.fei.securevault.client.domain.IntegrityReport;
import mx.uv.fei.securevault.client.navigation.BackgroundWork;
import mx.uv.fei.securevault.client.navigation.ViewNavigator;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.service.AuditService;
import mx.uv.fei.securevault.client.session.UserSession;


public class AuditorController {

    private static final String LOADING_LOG_TEXT = "Consultando la bitácora...";
    private static final String LOG_LOADED_TEXT = "Bitácora actualizada. Filas mostradas: ";
    private static final String VERIFYING_TEXT = "Verificando la integridad...";
    private static final String SESSION_EXPIRED_TEXT = "Tu sesión ya no es válida. Inicia sesión otra vez.";
    private static final String ALERT_TITLE = "Alerta de integridad";
    private static final String ALERT_STYLE = "-fx-text-fill: #b00020; -fx-font-weight: bold;";
    private static final String SAFE_STYLE = "-fx-text-fill: #1b5e20; -fx-font-weight: bold;";
    private static final String BROKEN_ROW_STYLE = "-fx-background-color: #ffcdd2;";
    private static final int SESSION_REJECTED_CODE = 100;
    private static final int PERMISSION_DENIED_CODE = 200;
    private static final int SERVER_FAILURE_CODE = 500;
    private static final Map<Integer, String> REJECTION_TEXTS = rejectionTexts();

    private final ViewNavigator navigator;
    private final UserSession session;
    private final AuditService auditService;
    private Optional<Long> brokenEntryId = Optional.empty();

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
    private TableView<AuditEntry> auditLogTableView;
    @FXML
    private TableColumn<AuditEntry, String> entryIdTableColumn;
    @FXML
    private TableColumn<AuditEntry, String> occurredAtTableColumn;
    @FXML
    private TableColumn<AuditEntry, String> usernameTableColumn;
    @FXML
    private TableColumn<AuditEntry, String> sourceIpTableColumn;
    @FXML
    private TableColumn<AuditEntry, String> actionTableColumn;
    @FXML
    private TableColumn<AuditEntry, String> resultTableColumn;
    @FXML
    private TableColumn<AuditEntry, String> detailTableColumn;
    @FXML
    private TableColumn<AuditEntry, String> previousHashTableColumn;
    @FXML
    private TableColumn<AuditEntry, String> currentHashTableColumn;
    @FXML
    private TableView<AuditedOrder> auditedOrdersTableView;
    @FXML
    private TableColumn<AuditedOrder, String> folioTableColumn;
    @FXML
    private TableColumn<AuditedOrder, String> verdictTableColumn;
    @FXML
    private TableColumn<AuditedOrder, String> reasonTableColumn;

    public AuditorController(ViewNavigator navigator, UserSession session, AuditService auditService) {
        this.navigator = navigator;
        this.session = session;
        this.auditService = auditService;
    }

    private static Map<Integer, String> rejectionTexts() {
        Map<Integer, String> texts = new HashMap<>();
        texts.put(PERMISSION_DENIED_CODE, "Tu usuario no puede consultar la bitácora.");
        texts.put(SERVER_FAILURE_CODE, "El servidor no pudo revisar la bitácora. Intenta de nuevo.");

        return Collections.unmodifiableMap(texts);
    }

    @FXML
    private void initialize() {
        sessionUserLabel.setText(session.getSummary());
        showAuditLogColumns();
        showColumn(folioTableColumn, IntegrityAlertText::folioOf);
        showColumn(verdictTableColumn, IntegrityAlertText::verdictOf);
        showColumn(reasonTableColumn, IntegrityAlertText::reasonOf);
        auditLogTableView.setRowFactory(table -> new BrokenEntryRow());
    }

    private void showAuditLogColumns() {
        showColumn(entryIdTableColumn, entry -> String.valueOf(entry.getId()));
        showColumn(occurredAtTableColumn, AuditEntry::getOccurredAt);
        showColumn(usernameTableColumn, AuditEntry::getUsername);
        showColumn(sourceIpTableColumn, AuditEntry::getSourceIp);
        showColumn(actionTableColumn, AuditEntry::getAction);
        showColumn(resultTableColumn, AuditEntry::getResult);
        showColumn(detailTableColumn, AuditEntry::getDetail);
        showColumn(previousHashTableColumn, AuditEntry::getPreviousHash);
        showColumn(currentHashTableColumn, AuditEntry::getCurrentHash);
    }

    private static <T> void showColumn(TableColumn<T, String> column, Function<T, String> value) {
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
    private void refreshAuditLog() {
        setBusy(true);
        integrityResultLabel.setStyle("");
        integrityResultLabel.setText(LOADING_LOG_TEXT);
        BackgroundWork.run(() -> auditService.listAuditLog(session), this::showAuditLog, this::showFailure);
    }

    @FXML
    private void verifyIntegrity() {
        setBusy(true);
        integrityResultLabel.setStyle("");
        integrityResultLabel.setText(VERIFYING_TEXT);
        BackgroundWork.run(() -> auditService.verifyIntegrity(session), this::showReport, this::showFailure);
    }

    private void showAuditLog(List<AuditEntry> entries) {
        setBusy(false);
        auditLogTableView.getItems().setAll(entries);
        integrityResultLabel.setText(LOG_LOADED_TEXT + entries.size());
    }

    private void showReport(IntegrityReport report) {
        setBusy(false);
        brokenEntryId = report.getBrokenEntryId();
        auditedOrdersTableView.getItems().setAll(report.getOrders());
        auditLogTableView.refresh();
        String summary = IntegrityAlertText.summaryOf(report);
        integrityResultLabel.setText(summary);
        integrityResultLabel.setStyle(report.isCompromised() ? ALERT_STYLE : SAFE_STYLE);
        if (report.isCompromised()) {
            raiseAlert(summary);
        }
    }

    private void raiseAlert(String summary) {
        Alert alert = new Alert(Alert.AlertType.ERROR, summary);
        alert.setTitle(ALERT_TITLE);
        alert.setHeaderText(ALERT_TITLE);
        alert.initOwner(verifyIntegrityButton.getScene().getWindow());
        alert.show();
    }

    private void showFailure(ServerCallException failure) {
        setBusy(false);
        if (failure.getCode() == SESSION_REJECTED_CODE) {
            navigator.showLogin(SESSION_EXPIRED_TEXT);
        } else {
            integrityResultLabel.setStyle(ALERT_STYLE);
            integrityResultLabel.setText(REJECTION_TEXTS.getOrDefault(failure.getCode(), failure.getMessage()));
        }
    }

    private void setBusy(boolean busy) {
        verifyIntegrityButton.setDisable(busy);
        refreshAuditLogButton.setDisable(busy);
        logOutButton.setDisable(busy);
    }

    private final class BrokenEntryRow extends TableRow<AuditEntry> {

        @Override
        protected void updateItem(AuditEntry entry, boolean empty) {
            super.updateItem(entry, empty);
            boolean broken = !empty && entry != null && brokenEntryId.map(id -> id == entry.getId()).orElse(false);
            setStyle(broken ? BROKEN_ROW_STYLE : "");
        }
    }
}

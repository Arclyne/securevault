package mx.uv.fei.securevault.client.controller;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import mx.uv.fei.securevault.client.domain.AuditedOrder;
import mx.uv.fei.securevault.client.domain.IntegrityReport;


final class IntegrityAlertText {

    private static final String INTACT_TEXT = "El servidor reporta la bitácora y todas las órdenes íntegras.";
    private static final String ALERT_PREFIX = "ALERTA DE INTEGRIDAD. ";
    private static final String BROKEN_ENTRY_TEXT = " Primera fila afectada: #%d.";
    private static final String MISSING_BEFORE_TEXT = " Faltan filas justo antes de la #%d.";
    private static final String MISSING_BEFORE_STATUS = "ENTRIES_MISSING_BEFORE";
    private static final String NOT_RECORDED_TEXT = " Aviso: esta verificación no quedó completa en la bitácora.";
    private static final String CORRUPT_ORDERS_TEXT = " Órdenes alteradas: %d.";
    private static final String UNKNOWN_STATUS_TEXT = "La bitácora reporta un estado desconocido: ";
    private static final String CORRECT_TEXT = "Correcta";
    private static final String CORRUPT_TEXT = "Alterada";
    private static final String ROW_ID_TEXT = "id=";
    private static final Map<String, String> CHAIN_TEXTS = chainTexts();
    private static final Map<String, String> TAMPERING_TEXTS = tamperingTexts();

    private IntegrityAlertText() {
    }

    private static Map<String, String> chainTexts() {
        Map<String, String> texts = new HashMap<>();
        texts.put("INTACT", "La cadena de la bitácora está íntegra.");
        texts.put("ANCHOR_BEHIND", "El ancla de la bitácora quedó una fila atrás (posible caída del servidor).");
        texts.put("ENTRY_ALTERED", "Una fila de la bitácora se modificó, se insertó a mano o no se puede leer.");
        texts.put("ENTRIES_MISSING_BEFORE", "Se borraron filas de la bitácora.");
        texts.put("ENTRIES_MISSING_AT_END", "Se borraron las últimas filas de la bitácora.");
        texts.put("ANCHOR_STALE", "El ancla de la bitácora es vieja; pudo restaurarse una copia anterior.");
        texts.put("ANCHOR_MISSING", "Falta el archivo de ancla de la bitácora.");

        return Collections.unmodifiableMap(texts);
    }

    private static Map<String, String> tamperingTexts() {
        Map<String, String> texts = new HashMap<>();
        texts.put("UNREADABLE_FIELD", "Un campo cifrado no se puede descifrar");
        texts.put("INVALID_VALUE", "Un valor no tiene el formato esperado");
        texts.put("DOCUMENT_SEQUENCE", "Faltan documentos o están fuera de orden");
        texts.put("DOCUMENT_HASH_MISMATCH", "El documento no coincide con su hash");
        texts.put("REQUESTER_KEY_UNAVAILABLE", "Falta la llave del solicitante");
        texts.put("INVALID_SIGNATURE", "La firma del solicitante no es válida");
        texts.put("DECISION_MISSING", "Faltan o sobran datos del dictamen");
        texts.put("AUTHORIZER_NOT_ALLOWED", "Quien decidió no podía autorizar esta orden");
        texts.put("AUTHORIZER_KEY_UNAVAILABLE", "Falta la llave del autorizador");
        texts.put("AUTHORIZER_SIGNATURE_INVALID", "La firma del autorizador no es válida");
        texts.put("UNREADABLE_ROW", "La fila de la orden no se puede leer");
        texts.put("ORDER_VANISHED", "La orden desapareció durante la revisión");

        return Collections.unmodifiableMap(texts);
    }

    static String summaryOf(IntegrityReport report) {
        String summary = INTACT_TEXT;
        if (report.isCompromised()) {
            summary = ALERT_PREFIX + chainTextOf(report.getChainStatus()) + brokenEntryTextOf(report)
                    + String.format(CORRUPT_ORDERS_TEXT, report.countCorruptOrders());
        }

        return report.isFullyRecorded() ? summary : summary + NOT_RECORDED_TEXT;
    }

    private static String brokenEntryTextOf(IntegrityReport report) {
        String pattern = MISSING_BEFORE_STATUS.equals(report.getChainStatus()) ? MISSING_BEFORE_TEXT : BROKEN_ENTRY_TEXT;

        return report.getBrokenEntryId().map(id -> String.format(pattern, id)).orElse("");
    }

    static String chainTextOf(String status) {
        return CHAIN_TEXTS.getOrDefault(status, UNKNOWN_STATUS_TEXT + status);
    }

    static String verdictOf(AuditedOrder order) {
        return order.isCorrect() ? CORRECT_TEXT : CORRUPT_TEXT;
    }

    static String reasonOf(AuditedOrder order) {
        String tampering = order.getTampering();
        return tampering == null ? "" : TAMPERING_TEXTS.getOrDefault(tampering, tampering);
    }

    static String folioOf(AuditedOrder order) {
        return order.getFolio() == null ? ROW_ID_TEXT + order.getId() : order.getFolio();
    }
}

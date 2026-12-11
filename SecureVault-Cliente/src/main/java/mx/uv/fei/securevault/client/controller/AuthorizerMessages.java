package mx.uv.fei.securevault.client.controller;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import mx.uv.fei.securevault.client.network.ServerCallException;


final class AuthorizerMessages {

    static final int SESSION_REJECTED_CODE = 100;
    private static final int PERMISSION_DENIED_CODE = 200;
    private static final int INVALID_INPUT_CODE = 300;
    private static final int INTEGRITY_FAILURE_CODE = 400;
    private static final int SERVER_FAILURE_CODE = 500;
    private static final Map<Integer, String> TEXTS = texts();
    private static final Map<Integer, String> DECISION_TEXTS = decisionTexts();

    private AuthorizerMessages() {
    }

    private static Map<Integer, String> texts() {
        Map<Integer, String> texts = new HashMap<>();
        texts.put(PERMISSION_DENIED_CODE, "Tu usuario no tiene permiso de autorizador para esta orden.");
        texts.put(INVALID_INPUT_CODE, "La orden ya no existe o ya no está pendiente. Actualiza la lista.");
        texts.put(INTEGRITY_FAILURE_CODE, "La orden no pasó la revisión de integridad del servidor.");
        texts.put(SERVER_FAILURE_CODE, "El servidor no pudo completar la petición. Intenta más tarde.");

        return Collections.unmodifiableMap(texts);
    }

    private static Map<Integer, String> decisionTexts() {
        Map<Integer, String> texts = new HashMap<>(TEXTS);
        texts.put(ServerCallException.NO_CODE, "No se supo si el dictamen se guardó; revisa la lista.");
        texts.put(INVALID_INPUT_CODE, "La orden ya no está pendiente, o la hora de tu equipo difiere más de "
                + "2 minutos de la del servidor. Actualiza la lista.");
        texts.put(INTEGRITY_FAILURE_CODE, "El servidor no aceptó tu firma o la orden no pasó su revisión de "
                + "integridad.");
        texts.put(SERVER_FAILURE_CODE, "El servidor no pudo guardar el dictamen. Revisa que tu llave pública "
                + "esté cargada.");

        return Collections.unmodifiableMap(texts);
    }

    static boolean mayHaveBeenSaved(ServerCallException failure) {
        return failure.getCode() == ServerCallException.NO_CODE || failure.getCode() == INVALID_INPUT_CODE;
    }

    static String decisionTextFor(ServerCallException failure) {
        return DECISION_TEXTS.getOrDefault(failure.getCode(), failure.getMessage());
    }

    static String textFor(ServerCallException failure) {
        return TEXTS.getOrDefault(failure.getCode(), failure.getMessage());
    }
}

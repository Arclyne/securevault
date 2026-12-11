package mx.uv.fei.securevault.client.crypto;


public enum SignatureVerdict {

    VALID("Verificada"),
    DOCUMENT_MISMATCH("El documento no coincide con su huella"),
    INVALID_SIGNATURE("No coincide con la llave del solicitante"),
    UNREADABLE_KEY("No se pudo leer la llave del solicitante");

    private final String displayText;

    SignatureVerdict(String displayText) {
        this.displayText = displayText;
    }

    public String getDisplayText() {
        return displayText;
    }
}

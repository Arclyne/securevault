package mx.uv.fei.securevault.client.domain;


public enum Decision {

    APPROVE("APROBADA", "Aprobar orden", "aprobada"),
    REJECT("RECHAZADA", "Rechazar orden", "rechazada");

    private final String protocolValue;
    private final String actionText;
    private final String resultText;

    Decision(String protocolValue, String actionText, String resultText) {
        this.protocolValue = protocolValue;
        this.actionText = actionText;
        this.resultText = resultText;
    }

    public String getProtocolValue() {
        return protocolValue;
    }

    public String getActionText() {
        return actionText;
    }

    public String getResultText() {
        return resultText;
    }
}

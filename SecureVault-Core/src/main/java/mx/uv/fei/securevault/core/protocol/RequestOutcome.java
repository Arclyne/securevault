package mx.uv.fei.securevault.core.protocol;


public final class RequestOutcome {

    private final String responseLine;
    private final boolean connectionKept;

    private RequestOutcome(String responseLine, boolean connectionKept) {
        this.responseLine = responseLine;
        this.connectionKept = connectionKept;
    }

    public static RequestOutcome keepConnection(String responseLine) {
        return new RequestOutcome(responseLine, true);
    }

    public static RequestOutcome closeConnection(String responseLine) {
        return new RequestOutcome(responseLine, false);
    }

    public String getResponseLine() {
        return responseLine;
    }

    public boolean isConnectionKept() {
        return connectionKept;
    }
}

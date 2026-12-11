package mx.uv.fei.securevault.core.protocol;


public enum ResponseStatus {
    OK("OK"),
    ERROR("ERROR");

    private final String protocolValue;

    ResponseStatus(String protocolValue) {
        this.protocolValue = protocolValue;
    }

    public String getProtocolValue() {
        return protocolValue;
    }
}

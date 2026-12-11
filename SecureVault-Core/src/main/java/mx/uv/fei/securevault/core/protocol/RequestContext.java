package mx.uv.fei.securevault.core.protocol;


public final class RequestContext {

    private final String sourceIp;

    public RequestContext(String sourceIp) {
        this.sourceIp = sourceIp;
    }

    public String getSourceIp() {
        return sourceIp;
    }
}

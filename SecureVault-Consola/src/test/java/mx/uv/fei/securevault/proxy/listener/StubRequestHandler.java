package mx.uv.fei.securevault.proxy.listener;


final class StubRequestHandler implements ClientRequestHandler {

    static final String CLOSE_REQUEST = "bye";
    static final String REPLY_PREFIX = "ok:";
    static final String REJECTED_PREFIX = "rejected:";
    static final String SEPARATOR = ":";

    @Override
    public HandlerReply handle(String line, String clientIp) {
        String reply = REPLY_PREFIX + clientIp + SEPARATOR + line;
        HandlerReply result = HandlerReply.keepOpen(reply);
        if (CLOSE_REQUEST.equals(line)) {
            result = HandlerReply.closeAfter(reply);
        }

        return result;
    }

    @Override
    public String reject(ListenerRejection rejection) {
        return REJECTED_PREFIX + rejection.name();
    }
}

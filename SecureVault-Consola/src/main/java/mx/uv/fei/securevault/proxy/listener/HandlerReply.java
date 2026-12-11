package mx.uv.fei.securevault.proxy.listener;


public final class HandlerReply {

    private final String line;
    private final boolean closeAfter;

    private HandlerReply(String line, boolean closeAfter) {
        this.line = line;
        this.closeAfter = closeAfter;
    }

    public static HandlerReply keepOpen(String line) {
        return new HandlerReply(line, false);
    }

    public static HandlerReply closeAfter(String line) {
        return new HandlerReply(line, true);
    }

    public String getLine() {
        return line;
    }

    public boolean isCloseAfter() {
        return closeAfter;
    }
}

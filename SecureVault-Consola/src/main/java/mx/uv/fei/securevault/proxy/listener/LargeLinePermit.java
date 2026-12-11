package mx.uv.fei.securevault.proxy.listener;


public final class LargeLinePermit {

    private static final String BUSY_MESSAGE = "Too many large requests in progress";

    private final LargeLineGate gate;
    private final String clientIp;
    private boolean held;

    LargeLinePermit(LargeLineGate gate, String clientIp) {
        this.gate = gate;
        this.clientIp = clientIp;
    }

    public void acquire() throws LargeLineBusyException {
        if (!held) {
            held = gate.tryEnter(clientIp);
        }
        if (!held) {
            throw new LargeLineBusyException(BUSY_MESSAGE);
        }
    }

    public void release() {
        if (held) {
            held = false;
            gate.leave(clientIp);
        }
    }
}

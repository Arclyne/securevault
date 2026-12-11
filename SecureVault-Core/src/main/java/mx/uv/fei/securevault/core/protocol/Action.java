package mx.uv.fei.securevault.core.protocol;


import java.util.Optional;


public enum Action {
    PING("PING"),
    LOGIN("LOGIN");

    private final String protocolValue;

    Action(String protocolValue) {
        this.protocolValue = protocolValue;
    }

    public static Optional<Action> fromProtocolValue(String value) {
        Optional<Action> found = Optional.empty();
        for (Action candidate : values()) {
            if (candidate.protocolValue.equals(value)) {
                found = Optional.of(candidate);
            }
        }

        return found;
    }

    public String getProtocolValue() {
        return protocolValue;
    }
}

package mx.uv.fei.securevault.core.session;


import java.util.regex.Matcher;
import java.util.regex.Pattern;


public final class SessionToken {

    public static final int MAX_LENGTH = 2048;
    public static final String SEPARATOR = ".";
    private static final Pattern FORMAT = Pattern.compile("([A-Za-z0-9_-]+)\\.([A-Za-z0-9_-]+)\\.([A-Za-z0-9_-]+)");
    private static final int HEADER_GROUP = 1;
    private static final int PAYLOAD_GROUP = 2;
    private static final int SIGNATURE_GROUP = 3;

    private final String header;
    private final String payload;
    private final String signature;

    SessionToken(String header, String payload, String signature) {
        this.header = header;
        this.payload = payload;
        this.signature = signature;
    }

    public static SessionToken parse(String value) throws InvalidSessionException {
        if (value.length() > MAX_LENGTH) {
            throw malformed();
        }
        Matcher matcher = FORMAT.matcher(value);
        if (!matcher.matches()) {
            throw malformed();
        }

        return new SessionToken(matcher.group(HEADER_GROUP), matcher.group(PAYLOAD_GROUP),
                matcher.group(SIGNATURE_GROUP));
    }

    public String getValue() {
        return getSignedPart() + SEPARATOR + signature;
    }

    String getHeader() {
        return header;
    }

    String getPayload() {
        return payload;
    }

    String getSignature() {
        return signature;
    }

    String getSignedPart() {
        return header + SEPARATOR + payload;
    }

    private static InvalidSessionException malformed() {
        return new InvalidSessionException(SessionFailure.anonymous(SessionProblem.MALFORMED));
    }
}

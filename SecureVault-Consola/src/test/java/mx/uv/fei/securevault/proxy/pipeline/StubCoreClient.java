package mx.uv.fei.securevault.proxy.pipeline;


import java.io.IOException;
import java.security.GeneralSecurityException;

import mx.uv.fei.securevault.proxy.forwarding.CoreClient;
import mx.uv.fei.securevault.proxy.forwarding.EnvelopeTooLargeException;


final class StubCoreClient implements CoreClient {

    static final String CORE_RESPONSE = "{\"status\":\"OK\",\"data\":{}}";
    private static final String UNREACHABLE_MESSAGE = "Core unreachable";
    private static final String TOO_LARGE_MESSAGE = "Envelope too large";

    private Outcome outcome = Outcome.ANSWER;
    private String lastBody;
    private String lastClientIp;
    private int forwardCount;

    enum Outcome {
        ANSWER,
        UNREACHABLE,
        TOO_LARGE
    }

    void setOutcome(Outcome outcome) {
        this.outcome = outcome;
    }

    String getLastBody() {
        return lastBody;
    }

    String getLastClientIp() {
        return lastClientIp;
    }

    int getForwardCount() {
        return forwardCount;
    }

    @Override
    public String forward(String body, String clientIp)
            throws GeneralSecurityException, EnvelopeTooLargeException, IOException {
        forwardCount++;
        lastBody = body;
        lastClientIp = clientIp;
        if (outcome == Outcome.UNREACHABLE) {
            throw new IOException(UNREACHABLE_MESSAGE);
        }
        if (outcome == Outcome.TOO_LARGE) {
            throw new EnvelopeTooLargeException(TOO_LARGE_MESSAGE);
        }

        return CORE_RESPONSE;
    }
}

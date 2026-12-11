package mx.uv.fei.securevault.core.protocol;


import mx.uv.fei.securevault.core.session.SessionFailure;


public final class SessionRejection {

    private final Action action;
    private final SessionFailure failure;

    public SessionRejection(Action action, SessionFailure failure) {
        this.action = action;
        this.failure = failure;
    }

    public Action getAction() {
        return action;
    }

    public SessionFailure getFailure() {
        return failure;
    }
}

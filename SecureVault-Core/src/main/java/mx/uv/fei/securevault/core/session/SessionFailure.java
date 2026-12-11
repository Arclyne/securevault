package mx.uv.fei.securevault.core.session;


import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Username;


public final class SessionFailure {

    private final SessionProblem problem;
    private final Optional<Username> knownUsername;
    private final Optional<String> knownTokenId;

    private SessionFailure(SessionProblem problem, Optional<Username> knownUsername, Optional<String> knownTokenId) {
        this.problem = problem;
        this.knownUsername = knownUsername;
        this.knownTokenId = knownTokenId;
    }

    public static SessionFailure anonymous(SessionProblem problem) {
        return new SessionFailure(problem, Optional.empty(), Optional.empty());
    }

    public static SessionFailure forSession(SessionProblem problem, SessionClaims claims) {
        return new SessionFailure(problem, Optional.of(claims.getUsername()), Optional.of(claims.getTokenId()));
    }

    public SessionProblem getProblem() {
        return problem;
    }

    public Optional<Username> getKnownUsername() {
        return knownUsername;
    }

    public Optional<String> getKnownTokenId() {
        return knownTokenId;
    }
}

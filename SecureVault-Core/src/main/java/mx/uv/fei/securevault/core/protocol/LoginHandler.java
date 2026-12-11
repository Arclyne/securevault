package mx.uv.fei.securevault.core.protocol;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Optional;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.Password;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.Secret;
import mx.uv.fei.securevault.core.user.LoginOutcome;
import mx.uv.fei.securevault.core.user.LoginResult;
import mx.uv.fei.securevault.core.user.LoginService;
import mx.uv.fei.securevault.core.user.UserCredentials;


public final class LoginHandler implements ActionHandler {

    public static final String USERNAME_FIELD = "username";
    public static final String PASSWORD_FIELD = "password";
    public static final String ROLE_FIELD = "role";
    private static final String LOGIN_UNAVAILABLE_MESSAGE = "Login could not be completed";
    private static final String HASHING_BUSY_MESSAGE = "Password hashing is saturated";
    private static final String LOGIN_NOT_AUDITED_MESSAGE = "Successful login could not be audited";

    private final LoginService loginService;
    private final AuditTrail auditTrail;

    public LoginHandler(LoginService loginService, AuditTrail auditTrail) {
        this.loginService = loginService;
        this.auditTrail = auditTrail;
    }

    @Override
    public JsonObject handle(JsonObject request, RequestContext context) throws RequestRejectedException {
        Optional<char[]> passwordCharacters = takePassword(request);
        try {
            Username username = readUsername(request).orElseThrow(LoginHandler::malformedRequest);
            char[] characters = passwordCharacters.orElseThrow(LoginHandler::malformedRequest);

            return respond(attempt(username, characters), context);
        } finally {
            passwordCharacters.ifPresent(Secret::wipe);
        }
    }

    private static LoginRejectedException malformedRequest() {
        return new LoginRejectedException(new LoginFailure(LoginOutcome.MALFORMED_REQUEST, Optional.empty()));
    }

    private Optional<char[]> takePassword(JsonObject request) {
        JsonElement field = request.remove(PASSWORD_FIELD);
        Optional<char[]> characters = Optional.empty();
        if (isText(field)) {
            characters = Optional.of(field.getAsString().toCharArray());
        }

        return characters;
    }

    private Optional<Username> readUsername(JsonObject request) {
        JsonElement field = request.get(USERNAME_FIELD);
        Optional<Username> username = Optional.empty();
        try {
            if (isText(field)) {
                username = Optional.of(Username.of(field.getAsString()));
            }
        } catch (IllegalArgumentException e) {
            username = Optional.empty();
        }

        return username;
    }

    private boolean isText(JsonElement field) {
        return field != null && field.isJsonPrimitive() && field.getAsJsonPrimitive().isString();
    }

    private LoginResult attempt(Username username, char[] passwordCharacters) throws RequestRejectedException {
        LoginResult result;
        try (Password password = toPassword(passwordCharacters)) {
            result = loginService.login(username, password);
        } catch (SQLException | GeneralSecurityException | IllegalArgumentException | IllegalStateException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, LOGIN_UNAVAILABLE_MESSAGE, e);
        }

        return result;
    }

    private Password toPassword(char[] passwordCharacters) throws LoginRejectedException {
        Password password;
        try {
            password = Password.of(passwordCharacters);
        } catch (IllegalArgumentException e) {
            throw malformedRequest();
        }

        return password;
    }

    private JsonObject respond(LoginResult result, RequestContext context) throws RequestRejectedException {
        LoginOutcome outcome = result.getOutcome();
        if (outcome == LoginOutcome.BUSY) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, HASHING_BUSY_MESSAGE);
        }
        if (outcome != LoginOutcome.SUCCESS) {
            throw new LoginRejectedException(new LoginFailure(outcome, knownUsername(result)));
        }
        UserCredentials account = result.getAccount().orElseThrow(IllegalStateException::new);
        recordSuccess(context, account.getUsername());

        return payloadFor(account);
    }

    private Optional<Username> knownUsername(LoginResult result) {
        return result.getAccount().map(UserCredentials::getUsername);
    }

    private void recordSuccess(RequestContext context, Username username) throws RequestRejectedException {
        try {
            auditTrail.loginSucceeded(context.getSourceIp(), username);
        } catch (AuditFailureException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, LOGIN_NOT_AUDITED_MESSAGE, e);
        }
    }

    private JsonObject payloadFor(UserCredentials account) {
        JsonObject payload = new JsonObject();
        payload.addProperty(USERNAME_FIELD, account.getUsername().getValue());
        payload.addProperty(ROLE_FIELD, account.getRole().name());

        return payload;
    }
}

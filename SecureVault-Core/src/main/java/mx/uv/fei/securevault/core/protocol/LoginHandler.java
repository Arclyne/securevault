package mx.uv.fei.securevault.core.protocol;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Optional;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.Password;
import mx.uv.fei.securevault.core.domain.TotpCode;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.Secret;
import mx.uv.fei.securevault.core.session.IssuedToken;
import mx.uv.fei.securevault.core.session.TokenCodec;
import mx.uv.fei.securevault.core.user.AccountSummary;
import mx.uv.fei.securevault.core.user.LoginOutcome;
import mx.uv.fei.securevault.core.user.LoginResult;
import mx.uv.fei.securevault.core.user.LoginService;


public final class LoginHandler implements ActionHandler {

    public static final String USERNAME_FIELD = "username";
    public static final String PASSWORD_FIELD = "password";
    public static final String TOTP_CODE_FIELD = "totpCode";
    public static final String ROLE_FIELD = "role";
    public static final String EXPIRES_AT_FIELD = "expiresAt";
    private static final String LOGIN_UNAVAILABLE_MESSAGE = "Login could not be completed";
    private static final String HASHING_BUSY_MESSAGE = "Password hashing is saturated";
    private static final String LOGIN_NOT_AUDITED_MESSAGE = "Successful login could not be audited";
    private static final String TOKEN_NOT_ISSUED_MESSAGE = "Session token could not be issued";

    private final LoginService loginService;
    private final TokenCodec tokenCodec;
    private final AuditTrail auditTrail;

    public LoginHandler(LoginService loginService, TokenCodec tokenCodec, AuditTrail auditTrail) {
        this.loginService = loginService;
        this.tokenCodec = tokenCodec;
        this.auditTrail = auditTrail;
    }

    @Override
    public JsonObject handle(JsonObject request, RequestContext context) throws RequestRejectedException {
        Optional<char[]> passwordCharacters = takePassword(request);
        try {
            Username username = readUsername(request).orElseThrow(LoginHandler::malformedRequest);
            TotpCode code = readTotpCode(request).orElseThrow(LoginHandler::malformedRequest);
            char[] characters = passwordCharacters.orElseThrow(LoginHandler::malformedRequest);

            return respond(attempt(username, characters, code), context);
        } finally {
            passwordCharacters.ifPresent(Secret::wipe);
        }
    }

    private static LoginRejectedException malformedRequest() {
        return new LoginRejectedException(new LoginFailure(LoginFailureReason.MALFORMED_REQUEST, Optional.empty()));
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

    private Optional<TotpCode> readTotpCode(JsonObject request) {
        JsonElement field = request.get(TOTP_CODE_FIELD);
        Optional<TotpCode> code = Optional.empty();
        try {
            if (isText(field)) {
                code = Optional.of(TotpCode.of(field.getAsString()));
            }
        } catch (IllegalArgumentException e) {
            code = Optional.empty();
        }

        return code;
    }

    private boolean isText(JsonElement field) {
        return field != null && field.isJsonPrimitive() && field.getAsJsonPrimitive().isString();
    }

    private LoginResult attempt(Username username, char[] passwordCharacters, TotpCode code)
            throws RequestRejectedException {
        LoginResult result;
        try (Password password = toPassword(passwordCharacters)) {
            result = loginService.login(username, password, code);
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
        Optional<AccountSummary> account = result.getAccount();
        if (outcome != LoginOutcome.SUCCESS || !account.isPresent()) {
            throw new LoginRejectedException(new LoginFailure(LoginFailureReason.of(outcome),
                    account.map(AccountSummary::getUsername)));
        }
        IssuedToken token = issueTokenFor(account.get());
        recordSuccess(context, account.get().getUsername());

        return payloadFor(account.get(), token);
    }

    private IssuedToken issueTokenFor(AccountSummary account) throws RequestRejectedException {
        IssuedToken token;
        try {
            token = tokenCodec.issue(account);
        } catch (GeneralSecurityException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, TOKEN_NOT_ISSUED_MESSAGE, e);
        }

        return token;
    }

    private void recordSuccess(RequestContext context, Username username) throws RequestRejectedException {
        try {
            auditTrail.loginSucceeded(context.getSourceIp(), username);
        } catch (AuditFailureException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, LOGIN_NOT_AUDITED_MESSAGE, e);
        }
    }

    private JsonObject payloadFor(AccountSummary account, IssuedToken token) {
        JsonObject payload = new JsonObject();
        payload.addProperty(USERNAME_FIELD, account.getUsername().getValue());
        payload.addProperty(ROLE_FIELD, account.getRole().getDatabaseValue());
        payload.addProperty(SessionGate.TOKEN_FIELD, token.getToken().getValue());
        payload.addProperty(EXPIRES_AT_FIELD, token.getClaims().getExpiresAt().getEpochSecond());

        return payload;
    }
}

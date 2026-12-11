package mx.uv.fei.securevault.client.service;

import java.util.Arrays;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.client.domain.Role;
import mx.uv.fei.securevault.client.network.CoreConnection;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.session.PendingLogin;
import mx.uv.fei.securevault.client.session.UserSession;


public final class SessionService {

    public static final String ACTION_FIELD = "action";
    public static final String TOKEN_FIELD = "token";
    private static final String LOGIN_ACTION = "LOGIN";
    private static final String LOGOUT_ACTION = "LOGOUT";
    private static final String USERNAME_FIELD = "username";
    private static final String PASSWORD_FIELD = "password";
    private static final String TOTP_CODE_FIELD = "totpCode";
    private static final String ROLE_FIELD = "role";
    private static final String INCOMPLETE_ANSWER_MESSAGE = "El servidor no devolvió una sesión completa.";

    private final CoreConnection connection;

    public SessionService(CoreConnection connection) {
        this.connection = connection;
    }

    public UserSession logIn(PendingLogin pending, char[] totpCode) throws ServerCallException {
        JsonObject request = new JsonObject();
        request.addProperty(ACTION_FIELD, LOGIN_ACTION);
        request.addProperty(USERNAME_FIELD, pending.getUsername().getValue());
        char[] password = pending.getPassword().readOnce();
        try {
            request.addProperty(PASSWORD_FIELD, new String(password));
            request.addProperty(TOTP_CODE_FIELD, new String(totpCode));
        } finally {
            Arrays.fill(password, '\0');
        }

        return sessionFrom(connection.call(request));
    }

    public void logOut(UserSession session) throws ServerCallException {
        JsonObject request = new JsonObject();
        request.addProperty(ACTION_FIELD, LOGOUT_ACTION);
        request.addProperty(TOKEN_FIELD, session.getToken());
        connection.call(request);
    }

    private static UserSession sessionFrom(JsonObject data) throws ServerCallException {
        String username = textOf(data, USERNAME_FIELD);
        String token = textOf(data, TOKEN_FIELD);
        Role role = Role.fromDatabaseValue(textOf(data, ROLE_FIELD)).orElse(null);
        if (username == null || token == null || role == null) {
            throw new ServerCallException(ServerCallException.NO_CODE, INCOMPLETE_ANSWER_MESSAGE);
        }

        return new UserSession(username, role, token);
    }

    static String textOf(JsonObject data, String field) {
        String text = null;
        if (data.has(field) && data.get(field).isJsonPrimitive()) {
            text = data.get(field).getAsString();
        }

        return text;
    }
}

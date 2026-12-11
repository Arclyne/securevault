package mx.uv.fei.securevault.client.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.List;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.client.domain.Password;
import mx.uv.fei.securevault.client.domain.Role;
import mx.uv.fei.securevault.client.domain.Username;
import mx.uv.fei.securevault.client.network.RequestChannel;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.session.PendingLogin;
import mx.uv.fei.securevault.client.session.UserSession;
import org.junit.jupiter.api.Test;


class SessionServiceTest {

    private static final String USERNAME = "autorizador1";
    private static final String PASSWORD = "Autorizador1#2026";
    private static final char[] CODE = {'1', '2', '3', '4', '5', '6'};
    private static final String TOKEN = "token-value";
    private static final String AUTHORIZER = "AUTORIZADOR";
    private static final String UNKNOWN_ROLE = "ADMIN";
    private static final String ACTION = "action";
    private static final String LOGIN = "LOGIN";
    private static final String LOGOUT = "LOGOUT";
    private static final String PASSWORD_FIELD = "password";
    private static final String TOTP_FIELD = "totpCode";
    private static final String TOKEN_FIELD = "token";
    private static final String CODE_TEXT = "123456";
    private static final String USERNAME_FIELD = "username";
    private static final String ROLE_FIELD = "role";

    @Test
    void logIn_ValidAnswer_SendsLoginAction() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(answer(AUTHORIZER));

        new SessionService(channel).logIn(pending(), CODE.clone());

        assertEquals(LOGIN, channel.lastRequest().get(ACTION).getAsString());
    }

    @Test
    void logIn_ValidAnswer_SendsPassword() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(answer(AUTHORIZER));

        new SessionService(channel).logIn(pending(), CODE.clone());

        assertEquals(PASSWORD, channel.lastRequest().get(PASSWORD_FIELD).getAsString());
    }

    @Test
    void logIn_ValidAnswer_SendsTotpCode() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(answer(AUTHORIZER));

        new SessionService(channel).logIn(pending(), CODE.clone());

        assertEquals(CODE_TEXT, channel.lastRequest().get(TOTP_FIELD).getAsString());
    }

    @Test
    void logIn_ValidAnswer_ReturnsRole() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(answer(AUTHORIZER));

        UserSession session = new SessionService(channel).logIn(pending(), CODE.clone());

        assertEquals(Role.AUTHORIZER, session.getRole());
    }

    @Test
    void logIn_UnknownRole_ThrowsServerCallException() {
        RecordingChannel channel = new RecordingChannel(answer(UNKNOWN_ROLE));
        SessionService service = new SessionService(channel);

        assertThrows(ServerCallException.class, () -> service.logIn(pending(), CODE.clone()));
    }

    @Test
    void logOut_OpenSession_SendsToken() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(new JsonObject());

        new SessionService(channel).logOut(new UserSession(USERNAME, Role.AUTHORIZER, TOKEN));

        assertEquals(TOKEN, channel.lastRequest().get(TOKEN_FIELD).getAsString());
    }

    @Test
    void logOut_OpenSession_SendsLogoutAction() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(new JsonObject());

        new SessionService(channel).logOut(new UserSession(USERNAME, Role.AUTHORIZER, TOKEN));

        assertEquals(LOGOUT, channel.lastRequest().get(ACTION).getAsString());
    }

    private static PendingLogin pending() {
        return new PendingLogin(new Username(USERNAME), Password.of(PASSWORD.toCharArray()));
    }

    private static JsonObject answer(String role) {
        JsonObject data = new JsonObject();
        data.addProperty(USERNAME_FIELD, USERNAME);
        data.addProperty(ROLE_FIELD, role);
        data.addProperty(TOKEN_FIELD, TOKEN);

        return data;
    }

    private static final class RecordingChannel implements RequestChannel {

        private final JsonObject answer;
        private final List<JsonObject> requests = new ArrayList<>();

        RecordingChannel(JsonObject answer) {
            this.answer = answer;
        }

        @Override
        public JsonObject call(JsonObject request) {
            requests.add(request);

            return answer;
        }

        JsonObject lastRequest() {
            return requests.get(requests.size() - 1);
        }
    }
}

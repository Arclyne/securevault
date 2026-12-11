package mx.uv.fei.securevault.client.network;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;


class ServerResponseTest {

    private static final String OK_RESPONSE = "{\"status\":\"OK\",\"data\":{\"message\":\"PONG\"}}";
    private static final String ERROR_RESPONSE = "{\"status\":\"ERROR\",\"code\":100,\"traceId\":\"abc\"}";
    private static final String NOT_JSON = "not json";
    private static final String OK_WITHOUT_DATA = "{\"status\":\"OK\"}";
    private static final String MESSAGE_FIELD = "message";
    private static final String PONG = "PONG";
    private static final int AUTHENTICATION_CODE = 100;

    @Test
    void dataOf_OkResponse_ReturnsData() throws ServerCallException {
        String message = ServerResponse.dataOf(OK_RESPONSE).get(MESSAGE_FIELD).getAsString();

        assertEquals(PONG, message);
    }

    @Test
    void dataOf_ErrorResponse_CarriesCode() {
        ServerCallException failure = assertThrows(ServerCallException.class,
                () -> ServerResponse.dataOf(ERROR_RESPONSE));

        assertEquals(AUTHENTICATION_CODE, failure.getCode());
    }

    @Test
    void dataOf_NotJson_ThrowsServerCallException() {
        assertThrows(ServerCallException.class, () -> ServerResponse.dataOf(NOT_JSON));
    }

    @Test
    void dataOf_OkWithoutData_ThrowsServerCallException() {
        assertThrows(ServerCallException.class, () -> ServerResponse.dataOf(OK_WITHOUT_DATA));
    }
}

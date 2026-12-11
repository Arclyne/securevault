package mx.uv.fei.securevault.client.service;

import java.util.Base64;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.client.domain.OrderDetail;
import mx.uv.fei.securevault.client.domain.PendingOrderList;
import mx.uv.fei.securevault.client.domain.SignedDecision;
import mx.uv.fei.securevault.client.network.RequestChannel;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.network.ServerResponse;
import mx.uv.fei.securevault.client.session.UserSession;


public final class AuthorizerService {

    private static final String LIST_PENDING_ACTION = "LIST_PENDING_ORDERS";
    private static final String GET_ORDER_ACTION = "GET_ORDER";
    private static final String DECIDE_ORDER_ACTION = "DECIDE_ORDER";
    private static final String DECISION_FIELD = "decision";
    private static final String DECIDED_AT_FIELD = "decidedAt";
    private static final String TOTP_CODE_FIELD = "totpCode";
    private static final String SIGNATURE_FIELD = "authorizerSignature";
    private static final String MESSAGE_FIELD = "message";
    private static final String STATUS_FIELD = "status";
    private static final String ORDER_DECIDED_MESSAGE = "ORDER_DECIDED";
    private static final String UNCONFIRMED_DECISION_MESSAGE =
            "El servidor no confirmó el dictamen. Actualiza la lista para revisarlo.";
    private static final String OTHER_ORDER_MESSAGE = "El servidor devolvió una orden distinta a la pedida.";

    private final RequestChannel connection;

    public AuthorizerService(RequestChannel connection) {
        this.connection = connection;
    }

    public PendingOrderList listPendingOrders(UserSession session) throws ServerCallException {
        return OrderJsonReader.pendingOf(connection.call(requestFor(LIST_PENDING_ACTION, session)));
    }

    public OrderDetail getOrder(UserSession session, String folio) throws ServerCallException {
        JsonObject request = requestFor(GET_ORDER_ACTION, session);
        request.addProperty(OrderJsonReader.FOLIO_FIELD, folio);
        OrderDetail order = OrderJsonReader.detailOf(connection.call(request));
        if (!folio.equals(order.getFolio())) {
            throw new ServerCallException(ServerCallException.NO_CODE, OTHER_ORDER_MESSAGE);
        }

        return order;
    }

    public void decideOrder(UserSession session, SignedDecision decision, char[] totpCode)
            throws ServerCallException {
        JsonObject request = requestFor(DECIDE_ORDER_ACTION, session);
        request.addProperty(OrderJsonReader.FOLIO_FIELD, decision.getFolio());
        request.addProperty(DECISION_FIELD, decision.getDecision().getProtocolValue());
        request.addProperty(DECIDED_AT_FIELD, decision.getDecidedAt());
        request.addProperty(TOTP_CODE_FIELD, new String(totpCode));
        request.addProperty(SIGNATURE_FIELD, Base64.getEncoder().encodeToString(decision.getSignature()));
        requireConfirmation(connection.call(request), decision);
    }

    private static void requireConfirmation(JsonObject data, SignedDecision decision) throws ServerCallException {
        boolean confirmed = ORDER_DECIDED_MESSAGE.equals(ServerResponse.textOf(data, MESSAGE_FIELD))
                && decision.getFolio().equals(ServerResponse.textOf(data, OrderJsonReader.FOLIO_FIELD))
                && decision.getDecision().getProtocolValue().equals(ServerResponse.textOf(data, STATUS_FIELD))
                && decision.getDecidedAt().equals(ServerResponse.textOf(data, DECIDED_AT_FIELD));
        if (!confirmed) {
            throw new ServerCallException(ServerCallException.NO_CODE, UNCONFIRMED_DECISION_MESSAGE);
        }
    }

    private static JsonObject requestFor(String action, UserSession session) {
        JsonObject request = new JsonObject();
        request.addProperty(SessionService.ACTION_FIELD, action);
        request.addProperty(SessionService.TOKEN_FIELD, session.getToken());

        return request;
    }
}

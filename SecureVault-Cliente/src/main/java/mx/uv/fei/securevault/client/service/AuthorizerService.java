package mx.uv.fei.securevault.client.service;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.client.domain.OrderDetail;
import mx.uv.fei.securevault.client.domain.PendingOrderList;
import mx.uv.fei.securevault.client.network.RequestChannel;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.session.UserSession;


public final class AuthorizerService {

    private static final String LIST_PENDING_ACTION = "LIST_PENDING_ORDERS";
    private static final String GET_ORDER_ACTION = "GET_ORDER";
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

    private static JsonObject requestFor(String action, UserSession session) {
        JsonObject request = new JsonObject();
        request.addProperty(SessionService.ACTION_FIELD, action);
        request.addProperty(SessionService.TOKEN_FIELD, session.getToken());

        return request;
    }
}

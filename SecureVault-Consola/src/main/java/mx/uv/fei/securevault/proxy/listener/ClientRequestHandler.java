package mx.uv.fei.securevault.proxy.listener;


public interface ClientRequestHandler {

    HandlerReply handle(String line, String clientIp);

    String reject(ListenerRejection rejection);
}

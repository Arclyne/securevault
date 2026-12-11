package mx.uv.fei.securevault.core.protocol;


import com.google.gson.JsonObject;


public interface ActionHandler {

    JsonObject handle(JsonObject request, RequestContext context) throws RequestRejectedException;
}

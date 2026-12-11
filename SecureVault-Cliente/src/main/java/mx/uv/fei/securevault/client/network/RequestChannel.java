package mx.uv.fei.securevault.client.network;

import com.google.gson.JsonObject;


public interface RequestChannel {

    JsonObject call(JsonObject request) throws ServerCallException;
}

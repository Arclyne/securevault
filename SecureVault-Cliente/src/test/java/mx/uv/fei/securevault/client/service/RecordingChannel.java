package mx.uv.fei.securevault.client.service;

import java.util.ArrayList;
import java.util.List;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.client.network.RequestChannel;


final class RecordingChannel implements RequestChannel {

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

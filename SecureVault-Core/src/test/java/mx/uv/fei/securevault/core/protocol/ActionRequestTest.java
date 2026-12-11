package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertFalse;

import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;


public class ActionRequestTest {

    private static final String EXTRA_FIELD = "extra";
    private static final String EXTRA_VALUE = "value";

    @Test
    public void getContent_OriginalChangedAfterConstruction_KeepsCopy() {
        JsonObject original = new JsonObject();
        ActionRequest request = new ActionRequest(Action.PING, original);
        original.addProperty(EXTRA_FIELD, EXTRA_VALUE);

        JsonObject content = request.getContent();

        assertFalse(content.has(EXTRA_FIELD));
    }

    @Test
    public void getContent_ReturnedCopyChanged_KeepsInternalContent() {
        ActionRequest request = new ActionRequest(Action.PING, new JsonObject());
        request.getContent().addProperty(EXTRA_FIELD, EXTRA_VALUE);

        JsonObject content = request.getContent();

        assertFalse(content.has(EXTRA_FIELD));
    }
}

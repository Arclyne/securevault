package mx.uv.fei.securevault.proxy.forwarding;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;


class ResponseLineReaderTest {

    private static final String RESPONSE = "{\"status\":\"OK\"}";
    private static final int LIMIT = 64;
    private static final String LINE_END = FrameFormat.LINE_END;

    @Test
    void read_LineWithFeed_ReturnsLineWithoutFeed() throws IOException {
        String line = new ResponseLineReader(LIMIT).read(input(RESPONSE + LINE_END));

        assertEquals(RESPONSE, line);
    }

    @Test
    void read_LineAtLimit_ReturnsLine() throws IOException {
        String line = new ResponseLineReader(RESPONSE.length()).read(input(RESPONSE + LINE_END));

        assertEquals(RESPONSE, line);
    }

    @Test
    void read_LineAboveLimit_ThrowsIOException() {
        ResponseLineReader reader = new ResponseLineReader(RESPONSE.length() - 1);

        assertThrows(IOException.class, () -> reader.read(input(RESPONSE + LINE_END)));
    }

    @Test
    void read_StreamEndsWithoutFeed_ThrowsEOFException() {
        ResponseLineReader reader = new ResponseLineReader(LIMIT);

        assertThrows(EOFException.class, () -> reader.read(input(RESPONSE)));
    }

    @Test
    void read_EmptyStream_ThrowsEOFException() {
        ResponseLineReader reader = new ResponseLineReader(LIMIT);

        assertThrows(EOFException.class, () -> reader.read(input("")));
    }

    @Test
    void read_InvalidUtf8_ThrowsIOException() {
        ResponseLineReader reader = new ResponseLineReader(LIMIT);
        InputStream invalid = new ByteArrayInputStream(new byte[] {(byte) 0xC3, (byte) 0x28, FrameFormat.LINE_FEED});

        assertThrows(IOException.class, () -> reader.read(invalid));
    }

    private InputStream input(String text) {
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
    }
}

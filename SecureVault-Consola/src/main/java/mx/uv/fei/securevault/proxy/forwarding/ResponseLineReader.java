package mx.uv.fei.securevault.proxy.forwarding;


import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;


public final class ResponseLineReader {

    private static final int END_OF_STREAM = -1;
    private static final int LINE_FEED = '\n';
    private static final String TOO_LONG_MESSAGE = "Core response exceeds ";
    private static final String BYTES_SUFFIX = " bytes";
    private static final String TRUNCATED_MESSAGE = "Core closed the connection before a full response";
    private static final String INVALID_UTF8_MESSAGE = "Core response is not valid UTF-8";

    private final int maxResponseBytes;

    public ResponseLineReader(int maxResponseBytes) {
        this.maxResponseBytes = maxResponseBytes;
    }

    public String read(InputStream input) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        int currentByte = input.read();
        while (currentByte != END_OF_STREAM && currentByte != LINE_FEED) {
            requireRoom(buffer);
            buffer.write(currentByte);
            currentByte = input.read();
        }
        if (currentByte != LINE_FEED) {
            throw new EOFException(TRUNCATED_MESSAGE);
        }

        return decode(buffer.toByteArray());
    }

    private void requireRoom(ByteArrayOutputStream buffer) throws IOException {
        if (buffer.size() >= maxResponseBytes) {
            throw new IOException(TOO_LONG_MESSAGE + maxResponseBytes + BYTES_SUFFIX);
        }
    }

    private String decode(byte[] lineBytes) throws IOException {
        String line;
        try {
            line = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(lineBytes))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new IOException(INVALID_UTF8_MESSAGE, e);
        }

        return line;
    }
}

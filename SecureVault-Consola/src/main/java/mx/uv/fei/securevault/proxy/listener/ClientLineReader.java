package mx.uv.fei.securevault.proxy.listener;


import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Optional;


public final class ClientLineReader {

    public static final int LARGE_LINE_THRESHOLD_BYTES = 64 * 1024;
    private static final int END_OF_STREAM = -1;
    private static final int LINE_FEED = '\n';
    private static final int CARRIAGE_RETURN = '\r';
    private static final String LINE_TOO_LONG_MESSAGE = "Line exceeds ";
    private static final String BYTES_SUFFIX = " bytes";
    private static final String TRUNCATED_LINE_MESSAGE = "Connection closed in the middle of a line";
    private static final String INVALID_UTF8_MESSAGE = "Line is not valid UTF-8";

    private final InputStream input;
    private final int maxLineBytes;
    private final LargeLinePermit largeLinePermit;

    public ClientLineReader(InputStream input, int maxLineBytes, LargeLinePermit largeLinePermit) {
        this.input = input;
        this.maxLineBytes = maxLineBytes;
        this.largeLinePermit = largeLinePermit;
    }

    public Optional<String> readLine() throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        int currentByte = input.read();
        boolean hasData = currentByte != END_OF_STREAM;
        while (currentByte != END_OF_STREAM && currentByte != LINE_FEED) {
            appendByte(buffer, currentByte);
            currentByte = input.read();
        }
        Optional<String> line = Optional.empty();
        if (hasData) {
            requireLineFeed(currentByte);
            line = Optional.of(decode(removeCarriageReturn(buffer.toByteArray())));
        }

        return line;
    }

    private void appendByte(ByteArrayOutputStream buffer, int currentByte) throws InvalidLineException {
        if (buffer.size() >= maxLineBytes) {
            throw new LineTooLongException(LINE_TOO_LONG_MESSAGE + maxLineBytes + BYTES_SUFFIX);
        }
        if (buffer.size() == LARGE_LINE_THRESHOLD_BYTES) {
            largeLinePermit.acquire();
        }
        buffer.write(currentByte);
    }

    private void requireLineFeed(int lastByte) throws InvalidLineException {
        if (lastByte != LINE_FEED) {
            throw new InvalidLineException(TRUNCATED_LINE_MESSAGE);
        }
    }

    private byte[] removeCarriageReturn(byte[] lineBytes) {
        byte[] result = lineBytes;
        int lastIndex = lineBytes.length - 1;
        if (lineBytes.length > 0 && lineBytes[lastIndex] == CARRIAGE_RETURN) {
            result = Arrays.copyOf(lineBytes, lastIndex);
        }

        return result;
    }

    private String decode(byte[] lineBytes) throws InvalidLineException {
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(lineBytes))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new InvalidLineException(INVALID_UTF8_MESSAGE, e);
        }

        return text;
    }
}

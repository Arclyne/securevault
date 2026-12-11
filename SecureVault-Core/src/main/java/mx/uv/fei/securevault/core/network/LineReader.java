package mx.uv.fei.securevault.core.network;


import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Optional;


public final class LineReader {

    private static final int END_OF_STREAM = -1;
    private static final int LINE_FEED = '\n';
    private static final int CARRIAGE_RETURN = '\r';

    private final InputStream input;
    private final int maxLineBytes;

    public LineReader(InputStream input, int maxLineBytes) {
        this.input = input;
        this.maxLineBytes = maxLineBytes;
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

    private void appendByte(ByteArrayOutputStream buffer, int currentByte) throws FrameTooLargeException {
        if (buffer.size() >= maxLineBytes) {
            throw new FrameTooLargeException("La línea supera " + maxLineBytes + " bytes");
        }
        buffer.write(currentByte);
    }

    private void requireLineFeed(int lastByte) throws MalformedFrameException {
        if (lastByte != LINE_FEED) {
            throw new MalformedFrameException("La conexión se cerró a mitad de una línea");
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

    private String decode(byte[] lineBytes) throws MalformedFrameException {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        String text;
        try {
            text = decoder.decode(ByteBuffer.wrap(lineBytes)).toString();
        } catch (CharacterCodingException e) {
            throw new MalformedFrameException("La línea no es UTF-8 válido", e);
        }

        return text;
    }
}

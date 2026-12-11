package mx.uv.fei.securevault.core.domain;


import java.util.Arrays;

import mx.uv.fei.securevault.core.security.Secret;


public final class Password implements AutoCloseable {

    public static final int MAX_LENGTH = 128;
    private static final String INVALID_PASSWORD_MESSAGE = "Invalid password length";
    private static final String MASK = "[PROTECTED]";
    private static final String CLOSED_PASSWORD_MESSAGE = "Password was already wiped";

    private final char[] characters;
    private boolean closed;

    private Password(char[] characters) {
        this.characters = characters;
    }

    public static Password of(char[] characters) {
        if (characters == null || characters.length == 0 || characters.length > MAX_LENGTH) {
            throw new IllegalArgumentException(INVALID_PASSWORD_MESSAGE);
        }

        return new Password(Arrays.copyOf(characters, characters.length));
    }

    public char[] copyCharacters() {
        if (closed) {
            throw new IllegalStateException(CLOSED_PASSWORD_MESSAGE);
        }

        return Arrays.copyOf(characters, characters.length);
    }

    @Override
    public void close() {
        Secret.wipe(characters);
        closed = true;
    }

    @Override
    public String toString() {
        return MASK;
    }
}

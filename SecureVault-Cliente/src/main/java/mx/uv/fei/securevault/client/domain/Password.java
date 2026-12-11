package mx.uv.fei.securevault.client.domain;

import java.util.Arrays;


public final class Password implements AutoCloseable {

    public static final int MAX_LENGTH = 128;
    private static final String MASK = "[PROTECTED]";

    private final char[] characters;
    private boolean wiped;

    private Password(char[] characters) {
        this.characters = characters;
    }

    public static Password of(char[] characters) {
        if (characters == null || characters.length == 0 || characters.length > MAX_LENGTH) {
            throw new IllegalArgumentException("Contraseña invalida");
        }
        return new Password(Arrays.copyOf(characters, characters.length));
    }

    public char[] readOnce() {
        if (wiped) {
            throw new IllegalStateException("La contraseña ya fue leída");
        }
        char[] copy = Arrays.copyOf(characters, characters.length);
        close();
        return copy;
    }

    @Override
    public void close() {
        Arrays.fill(characters, '\0');
        wiped = true;
    }

    @Override
    public String toString() {
        return MASK;
    }
}
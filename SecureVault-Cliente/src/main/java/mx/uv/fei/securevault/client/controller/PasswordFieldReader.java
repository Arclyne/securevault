package mx.uv.fei.securevault.client.controller;

import javafx.scene.control.PasswordField;


final class PasswordFieldReader {

    private PasswordFieldReader() {
    }

    static char[] readAndClear(PasswordField passwordField) {
        CharSequence typedText = passwordField.getCharacters();
        char[] characters = new char[typedText.length()];
        for (int i = 0; i < typedText.length(); i++) {
            characters[i] = typedText.charAt(i);
        }
        passwordField.clear();
        return characters;
    }
}
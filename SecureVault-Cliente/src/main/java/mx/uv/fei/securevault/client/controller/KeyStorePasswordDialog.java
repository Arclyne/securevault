package mx.uv.fei.securevault.client.controller;

import java.util.Arrays;
import java.util.Optional;

import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.PasswordField;


final class KeyStorePasswordDialog {

    private static final String HEADER_TEXT = "Escribe la contraseña de tu llave para firmar";
    private static final String CANCELLED_TEXT = "Firma cancelada";

    private KeyStorePasswordDialog() {
    }

    static char[] ask(String title) {
        PasswordField keyStorePasswordField = new PasswordField();
        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.setTitle(title);
        dialog.setHeaderText(HEADER_TEXT);
        dialog.getDialogPane().setContent(keyStorePasswordField);
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        Optional<ButtonType> pressedButton = dialog.showAndWait();
        char[] typedPassword = PasswordFieldReader.readAndClear(keyStorePasswordField);
        if (!pressedButton.isPresent() || pressedButton.get() != ButtonType.OK) {
            Arrays.fill(typedPassword, '\0');
            throw new IllegalArgumentException(CANCELLED_TEXT);
        }

        return typedPassword;
    }
}

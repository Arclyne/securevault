package mx.uv.fei.securevault.client.controller;

import java.util.Arrays;

import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import mx.uv.fei.securevault.client.domain.Password;
import mx.uv.fei.securevault.client.domain.Username;
import mx.uv.fei.securevault.client.navigation.ViewNavigator;
import mx.uv.fei.securevault.client.session.PendingLogin;


public class LoginController {

    private static final String INVALID_CREDENTIALS_MESSAGE = "Usuario o contraseña con formato inválido";

    private final ViewNavigator navigator;
    private final String notice;

    @FXML
    private TextField usernameTextField;
    @FXML
    private PasswordField passwordField;
    @FXML
    private Button logInButton;
    @FXML
    private Label errorLabel;

    public LoginController(ViewNavigator navigator, String notice) {
        this.navigator = navigator;
        this.notice = notice;
    }

    @FXML
    private void initialize() {
        errorLabel.setText(notice);
    }

    @FXML
    private void logIn() {
        char[] typedCharacters = PasswordFieldReader.readAndClear(passwordField);
        try {
            Username username = new Username(usernameTextField.getText().trim());
            navigator.showMfa(new PendingLogin(username, Password.of(typedCharacters)));
        } catch (IllegalArgumentException e) {
            errorLabel.setText(INVALID_CREDENTIALS_MESSAGE);
        } finally {
            Arrays.fill(typedCharacters, '\0');
        }
    }
}

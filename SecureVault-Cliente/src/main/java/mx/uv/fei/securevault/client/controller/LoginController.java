package mx.uv.fei.securevault.client.controller;

import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import mx.uv.fei.securevault.client.domain.Password;
import mx.uv.fei.securevault.client.domain.Role;
import mx.uv.fei.securevault.client.domain.Username;
import mx.uv.fei.securevault.client.navigation.ViewNavigator;
import mx.uv.fei.securevault.client.session.UserSession;

import java.util.Arrays;


public class LoginController {

    private static final String INVALID_CREDENTIALS_MESSAGE = "Usuario o contraseña incorrectos";
    private static final String DEMO_OPERATOR_PREFIX = "operador";
    private static final String DEMO_AUTHORIZER_PREFIX = "autorizador";
    private static final String DEMO_AUDITOR_PREFIX = "auditor";

    private final ViewNavigator navigator;

    @FXML
    private TextField usernameTextField;
    @FXML
    private PasswordField passwordField;
    @FXML
    private Button logInButton;
    @FXML
    private Label errorLabel;

    public LoginController(ViewNavigator navigator) {
        this.navigator = navigator;
    }

    @FXML
    private void logIn() {
        char[] typedCharacters = PasswordFieldReader.readAndClear(passwordField);
        try (Password password = Password.of(typedCharacters)) {
            Username username = new Username(usernameTextField.getText().trim());
            Role demoRole = findDemoRole(username.getValue());
            if (demoRole == null) {
                errorLabel.setText(INVALID_CREDENTIALS_MESSAGE);
            } else {
                navigator.startSession(new UserSession(username.getValue(), demoRole));
            }
        } catch (IllegalArgumentException e) {
            errorLabel.setText(INVALID_CREDENTIALS_MESSAGE);
        } finally {
            Arrays.fill(typedCharacters, '\0');
        }
    }

    private Role findDemoRole(String username) {
        Role demoRole = null;
        if (username.startsWith(DEMO_OPERATOR_PREFIX)) {
            demoRole = Role.OPERATOR;
        } else if (username.startsWith(DEMO_AUTHORIZER_PREFIX)) {
            demoRole = Role.AUTHORIZER;
        } else if (username.startsWith(DEMO_AUDITOR_PREFIX)) {
            demoRole = Role.AUDITOR;
        }
        return demoRole;
    }
}

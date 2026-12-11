package mx.uv.fei.securevault.client.controller;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.GridPane;
import mx.uv.fei.securevault.client.navigation.BackgroundWork;
import mx.uv.fei.securevault.client.navigation.ViewNavigator;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.service.SessionService;
import mx.uv.fei.securevault.client.session.PendingLogin;
import mx.uv.fei.securevault.client.session.UserSession;


public class MfaController {

    private static final int CODE_LENGTH = 6;
    private static final int KEYPAD_COLUMNS = 3;
    private static final double KEY_SIZE = 60;
    private static final int AUTHENTICATION_CODE = 100;
    private static final String INCOMPLETE_CODE_MESSAGE = "Escribe los 6 dígitos del código";
    private static final String REJECTED_LOGIN_MESSAGE =
            "Usuario, contraseña o código incorrectos. Vuelve a iniciar sesión.";

    private final ViewNavigator navigator;
    private final PendingLogin pendingLogin;
    private final SessionService sessionService;
    private final char[] code = new char[CODE_LENGTH];
    private int typedDigits;

    @FXML
    private Label codeDisplayLabel;
    @FXML
    private GridPane keypadGridPane;
    @FXML
    private Button deleteDigitButton;
    @FXML
    private Button clearCodeButton;
    @FXML
    private Button cancelButton;
    @FXML
    private Button confirmCodeButton;
    @FXML
    private Label errorLabel;

    public MfaController(ViewNavigator navigator, PendingLogin pendingLogin, SessionService sessionService) {
        this.navigator = navigator;
        this.pendingLogin = pendingLogin;
        this.sessionService = sessionService;
    }

    @FXML
    private void initialize() {
        buildShuffledKeypad();
        refreshCodeDisplay();
    }

    private void buildShuffledKeypad() {
        List<Integer> digits = new ArrayList<>();
        for (int digit = 0; digit <= 9; digit++) {
            digits.add(digit);
        }
        Collections.shuffle(digits, new SecureRandom());
        for (int position = 0; position < digits.size(); position++) {
            Button key = createKey(Character.forDigit(digits.get(position), 10));
            keypadGridPane.add(key, position % KEYPAD_COLUMNS, position / KEYPAD_COLUMNS);
        }
    }

    private Button createKey(char digit) {
        Button key = new Button(String.valueOf(digit));
        key.setPrefSize(KEY_SIZE, KEY_SIZE);
        key.setFocusTraversable(false);
        key.setOnAction(event -> addDigit(digit));
        return key;
    }

    private void addDigit(char digit) {
        if (typedDigits < CODE_LENGTH) {
            code[typedDigits] = digit;
            typedDigits++;
            errorLabel.setText("");
            refreshCodeDisplay();
        }
    }

    private void refreshCodeDisplay() {
        StringBuilder display = new StringBuilder();
        for (int position = 0; position < CODE_LENGTH; position++) {
            display.append(position < typedDigits ? "● " : "○ ");
        }
        codeDisplayLabel.setText(display.toString().trim());
    }

    @FXML
    private void deleteDigit() {
        if (typedDigits > 0) {
            typedDigits--;
            code[typedDigits] = '\0';
            refreshCodeDisplay();
        }
    }

    @FXML
    private void clearCode() {
        Arrays.fill(code, '\0');
        typedDigits = 0;
        refreshCodeDisplay();
    }

    @FXML
    private void cancel() {
        clearCode();
        navigator.showLogin();
    }

    @FXML
    private void confirmCode() {
        if (typedDigits != CODE_LENGTH) {
            errorLabel.setText(INCOMPLETE_CODE_MESSAGE);
        } else {
            submitCode();
        }
    }

    private void submitCode() {
        char[] submitted = Arrays.copyOf(code, CODE_LENGTH);
        clearCode();
        keypadGridPane.setDisable(true);
        confirmCodeButton.setDisable(true);
        BackgroundWork.run(() -> logIn(submitted), navigator::startSession,
                e -> navigator.showLogin(messageFor(e)));
    }

    private UserSession logIn(char[] submitted) throws ServerCallException {
        try {
            return sessionService.logIn(pendingLogin, submitted);
        } finally {
            Arrays.fill(submitted, '\0');
        }
    }

    private static String messageFor(ServerCallException failure) {
        String message = failure.getMessage();
        if (failure.getCode() == AUTHENTICATION_CODE) {
            message = REJECTED_LOGIN_MESSAGE;
        }

        return message;
    }
}
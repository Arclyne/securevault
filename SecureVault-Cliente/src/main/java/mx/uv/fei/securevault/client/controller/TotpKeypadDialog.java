package mx.uv.fei.securevault.client.controller;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;


final class TotpKeypadDialog {

    private static final int CODE_LENGTH = 6;
    private static final int KEYPAD_COLUMNS = 3;
    private static final int DIGIT_RADIX = 10;
    private static final int HIGHEST_DIGIT = 9;
    private static final double KEY_SIZE = 54;
    private static final double SPACING = 8;
    private static final String TYPED_MARK = "● ";
    private static final String EMPTY_MARK = "○ ";
    private static final String DELETE_TEXT = "Borrar";
    private static final String CLEAR_TEXT = "Limpiar";
    private static final String INCOMPLETE_TEXT = "Escribe los 6 dígitos del código";
    private static final String CANCELLED_TEXT = "Dictamen cancelado";

    private final char[] code = new char[CODE_LENGTH];
    private final Label codeDisplayLabel = new Label();
    private int typedDigits;

    private TotpKeypadDialog() {
    }

    static char[] ask(String title, String header) {
        return new TotpKeypadDialog().show(title, header);
    }

    private char[] show(String title, String header) {
        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.setTitle(title);
        dialog.setHeaderText(header);
        dialog.getDialogPane().setContent(buildContent());
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        refreshCodeDisplay();
        Optional<ButtonType> pressedButton = dialog.showAndWait();
        char[] typedCode = Arrays.copyOf(code, typedDigits);
        Arrays.fill(code, '\0');
        if (!pressedButton.isPresent() || pressedButton.get() != ButtonType.OK) {
            Arrays.fill(typedCode, '\0');
            throw new IllegalArgumentException(CANCELLED_TEXT);
        }
        if (typedCode.length != CODE_LENGTH) {
            Arrays.fill(typedCode, '\0');
            throw new IllegalArgumentException(INCOMPLETE_TEXT);
        }

        return typedCode;
    }

    private VBox buildContent() {
        GridPane keypad = new GridPane();
        keypad.setHgap(SPACING);
        keypad.setVgap(SPACING);
        List<Integer> digits = new ArrayList<>();
        for (int digit = 0; digit <= HIGHEST_DIGIT; digit++) {
            digits.add(digit);
        }
        Collections.shuffle(digits, new SecureRandom());
        for (int position = 0; position < digits.size(); position++) {
            keypad.add(createKey(Character.forDigit(digits.get(position), DIGIT_RADIX)),
                    position % KEYPAD_COLUMNS, position / KEYPAD_COLUMNS);
        }
        Button deleteButton = new Button(DELETE_TEXT);
        deleteButton.setOnAction(event -> deleteDigit());
        Button clearButton = new Button(CLEAR_TEXT);
        clearButton.setOnAction(event -> clearCode());

        return new VBox(SPACING, codeDisplayLabel, keypad, new HBox(SPACING, deleteButton, clearButton));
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
            refreshCodeDisplay();
        }
    }

    private void deleteDigit() {
        if (typedDigits > 0) {
            typedDigits--;
            code[typedDigits] = '\0';
            refreshCodeDisplay();
        }
    }

    private void clearCode() {
        Arrays.fill(code, '\0');
        typedDigits = 0;
        refreshCodeDisplay();
    }

    private void refreshCodeDisplay() {
        StringBuilder display = new StringBuilder();
        for (int position = 0; position < CODE_LENGTH; position++) {
            display.append(position < typedDigits ? TYPED_MARK : EMPTY_MARK);
        }
        codeDisplayLabel.setText(display.toString().trim());
    }
}

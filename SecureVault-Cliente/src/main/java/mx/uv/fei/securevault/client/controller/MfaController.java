package mx.uv.fei.securevault.client.controller;

import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.GridPane;


public class MfaController {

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

    @FXML
    private void deleteDigit() {
    }

    @FXML
    private void clearCode() {
    }

    @FXML
    private void cancel() {
    }

    @FXML
    private void confirmCode() {
    }
}

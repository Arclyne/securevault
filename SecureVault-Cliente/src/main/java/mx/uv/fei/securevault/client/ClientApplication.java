package mx.uv.fei.securevault.client;

import javafx.application.Application;
import javafx.stage.Stage;
import mx.uv.fei.securevault.client.navigation.ViewNavigator;


public class ClientApplication extends Application {

    @Override
    public void start(Stage primaryStage) {
        ViewNavigator navigator = new ViewNavigator(primaryStage);
        navigator.showLogin();
        primaryStage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}

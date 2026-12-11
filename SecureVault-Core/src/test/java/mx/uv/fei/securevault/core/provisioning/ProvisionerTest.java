package mx.uv.fei.securevault.core.provisioning;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import mx.uv.fei.securevault.core.user.SecondFactor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class ProvisionerTest {

    private static final String SQL_FILE = "totp-usuarios.sql";
    private static final String SECRETS_FILE = "totp-secretos.txt";
    private static final String FIRST_USER = "operador1";
    private static final String SECOND_USER = "autorizador1";
    private static final String INVALID_USER = "Operador1";
    private static final String SECOND_USER_CONDITION = "WHERE usuario = '" + SECOND_USER + "';";
    private static final int SQL_FILE_ARGUMENT = 0;
    private static final int SECRETS_FILE_ARGUMENT = 1;
    private static final int OUTPUT_ARGUMENTS = 2;
    private static final int USE_DATABASE_LINE = 0;
    private static final int SQL_LINES_FOR_TWO_USERS = 3;
    private static final int SECRET_LINES_FOR_TWO_USERS = 2;
    private static final int SECOND_USER_SECRET_LINE = 1;
    private static final int BASE32_FIELD = 1;
    private static final String FIELD_SEPARATOR = " ";
    private static final String BASE64_START = "FROM_BASE64('";
    private static final String BASE64_END = "')";
    private static final byte[] EXISTING_SECRETS = "existing secrets".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path folder;

    @Test
    public void run_TwoUsers_ReturnsOk() {
        assertEquals(Provisioner.EXIT_OK, Provisioner.run(arguments(FIRST_USER, SECOND_USER), validEnvironment()));
    }

    @Test
    public void run_TwoUsers_WritesUseDatabaseFirst() throws Exception {
        Provisioner.run(arguments(FIRST_USER, SECOND_USER), validEnvironment());

        assertEquals(TotpEnrollment.SQL_USE_DATABASE, readLines(SQL_FILE).get(USE_DATABASE_LINE));
    }

    @Test
    public void run_TwoUsers_WritesOneUpdatePerUser() throws Exception {
        Provisioner.run(arguments(FIRST_USER, SECOND_USER), validEnvironment());

        assertEquals(SQL_LINES_FOR_TWO_USERS, readLines(SQL_FILE).size());
    }

    @Test
    public void run_TwoUsers_WritesOneSecretLinePerUser() throws Exception {
        Provisioner.run(arguments(FIRST_USER, SECOND_USER), validEnvironment());

        assertEquals(SECRET_LINES_FOR_TWO_USERS, readLines(SECRETS_FILE).size());
    }

    @Test
    public void run_SecondUser_WritesUpdateForThatUser() throws Exception {
        Provisioner.run(arguments(FIRST_USER, SECOND_USER), validEnvironment());

        String lastStatement = readLines(SQL_FILE).get(SQL_LINES_FOR_TWO_USERS - 1);

        assertTrue(lastStatement.endsWith(SECOND_USER_CONDITION));
    }

    @Test
    public void run_SecondUser_SqlSecretMatchesAuthenticatorSecret() throws Exception {
        Provisioner.run(arguments(FIRST_USER, SECOND_USER), validEnvironment());

        String statement = readLines(SQL_FILE).get(SQL_LINES_FOR_TWO_USERS - 1);
        byte[] sealedSecret = Base64.getDecoder().decode(statement.substring(
                statement.indexOf(BASE64_START) + BASE64_START.length(), statement.indexOf(BASE64_END)));
        byte[] secret = new FieldCipher(TestSecretKeys.dataKey()).decrypt(sealedSecret,
                SecondFactor.secretLocationOf(Username.of(SECOND_USER)));
        String authenticatorSecret = readLines(SECRETS_FILE).get(SECOND_USER_SECRET_LINE)
                .split(FIELD_SEPARATOR)[BASE32_FIELD];

        assertEquals(authenticatorSecret, Base32.encode(secret));
    }

    @Test
    public void run_RepeatedUsername_ReturnsUsageError() {
        assertEquals(Provisioner.EXIT_USAGE, Provisioner.run(arguments(FIRST_USER, FIRST_USER), validEnvironment()));
    }

    @Test
    public void run_SameOutputFile_ReturnsUsageError() {
        String sameFile = folder.resolve(SQL_FILE).toString();

        int exitCode = Provisioner.run(new String[] {sameFile, sameFile, FIRST_USER}, validEnvironment());

        assertEquals(Provisioner.EXIT_USAGE, exitCode);
    }

    @Test
    public void run_ExistingSecretsFile_ReturnsWriteError() throws Exception {
        Files.write(folder.resolve(SECRETS_FILE), EXISTING_SECRETS);

        assertEquals(Provisioner.EXIT_WRITE_FAILED, Provisioner.run(arguments(FIRST_USER), validEnvironment()));
    }

    @Test
    public void run_ExistingSecretsFile_RemovesSqlFile() throws Exception {
        Files.write(folder.resolve(SECRETS_FILE), EXISTING_SECRETS);

        Provisioner.run(arguments(FIRST_USER), validEnvironment());

        assertFalse(Files.exists(folder.resolve(SQL_FILE)));
    }

    @Test
    public void run_ExistingSecretsFile_KeepsExistingSecrets() throws Exception {
        Files.write(folder.resolve(SECRETS_FILE), EXISTING_SECRETS);

        Provisioner.run(arguments(FIRST_USER), validEnvironment());

        assertArrayEquals(EXISTING_SECRETS, Files.readAllBytes(folder.resolve(SECRETS_FILE)));
    }

    @Test
    public void run_NoUsernames_ReturnsUsageError() {
        assertEquals(Provisioner.EXIT_USAGE, Provisioner.run(arguments(), validEnvironment()));
    }

    @Test
    public void run_InvalidUsername_ReturnsUsageError() {
        assertEquals(Provisioner.EXIT_USAGE, Provisioner.run(arguments(FIRST_USER, INVALID_USER), validEnvironment()));
    }

    @Test
    public void run_InvalidUsername_WritesNoSqlFile() {
        Provisioner.run(arguments(FIRST_USER, INVALID_USER), validEnvironment());

        assertFalse(Files.exists(folder.resolve(SQL_FILE)));
    }

    @Test
    public void run_MissingDataKey_ReturnsConfigError() {
        Function<String, String> emptyEnvironment = new HashMap<String, String>()::get;

        assertEquals(Provisioner.EXIT_INVALID_CONFIG, Provisioner.run(arguments(FIRST_USER), emptyEnvironment));
    }

    @Test
    public void run_ExistingSqlFile_ReturnsWriteError() throws Exception {
        Files.write(folder.resolve(SQL_FILE), new byte[0]);

        assertEquals(Provisioner.EXIT_WRITE_FAILED, Provisioner.run(arguments(FIRST_USER), validEnvironment()));
    }

    @Test
    public void run_ExistingSqlFile_WritesNoSecretsFile() throws Exception {
        Files.write(folder.resolve(SQL_FILE), new byte[0]);

        Provisioner.run(arguments(FIRST_USER), validEnvironment());

        assertFalse(Files.exists(folder.resolve(SECRETS_FILE)));
    }

    private String[] arguments(String... usernames) {
        String[] arguments = new String[usernames.length + OUTPUT_ARGUMENTS];
        arguments[SQL_FILE_ARGUMENT] = folder.resolve(SQL_FILE).toString();
        arguments[SECRETS_FILE_ARGUMENT] = folder.resolve(SECRETS_FILE).toString();
        System.arraycopy(usernames, 0, arguments, OUTPUT_ARGUMENTS, usernames.length);

        return arguments;
    }

    private List<String> readLines(String fileName) throws Exception {
        return Files.readAllLines(folder.resolve(fileName), StandardCharsets.UTF_8);
    }

    private static Function<String, String> validEnvironment() {
        Map<String, String> variables = new HashMap<>();
        variables.put(AppConfigLoader.DATA_KEY_VARIABLE, TestSecretKeys.ENCODED_DATA_KEY);

        return variables::get;
    }
}

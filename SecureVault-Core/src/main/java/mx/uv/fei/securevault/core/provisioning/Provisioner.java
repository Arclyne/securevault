package mx.uv.fei.securevault.core.provisioning;


import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.config.ConfigException;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.FieldCipher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class Provisioner {

    public static final int EXIT_OK = 0;
    public static final int EXIT_USAGE = 1;
    public static final int EXIT_INVALID_CONFIG = 2;
    public static final int EXIT_WRITE_FAILED = 3;
    private static final Logger log = LoggerFactory.getLogger(Provisioner.class);
    private static final int SQL_FILE_ARGUMENT = 0;
    private static final int SECRETS_FILE_ARGUMENT = 1;
    private static final int FIRST_USERNAME_ARGUMENT = 2;
    private static final String USAGE_LOG = "Usage: Provisioner <sql-output> <secrets-output> <username>...";
    private static final String MISSING_ARGUMENTS_MESSAGE = "Expected two output files and at least one username";
    private static final String INVALID_ARGUMENTS_LOG = "Invalid arguments: {}";
    private static final String INVALID_CONFIG_LOG = "Invalid configuration: {}";
    private static final String REPEATED_USERNAME_MESSAGE = "Repeated username: ";
    private static final String SAME_OUTPUT_MESSAGE = "The SQL and secrets outputs must be different files";
    private static final String WRITE_FAILED_LOG = "Could not write the provisioning files ({}): {}";
    private static final String DONE_LOG = "Enrolled {} users; SQL in {}, authenticator secrets in {}";

    private Provisioner() {
    }

    public static void main(String[] args) {
        System.exit(run(args, System::getenv));
    }

    public static int run(String[] args, Function<String, String> environment) {
        int exitCode = EXIT_USAGE;
        try {
            List<Username> usernames = readUsernames(args);
            Path sqlFile = Paths.get(args[SQL_FILE_ARGUMENT]);
            Path secretsFile = Paths.get(args[SECRETS_FILE_ARGUMENT]);
            requireDifferentFiles(sqlFile, secretsFile);
            TotpProvisioner provisioner = new TotpProvisioner(new FieldCipher(AppConfigLoader.loadDataKey(environment)));
            exitCode = writeEnrollments(sqlFile, secretsFile, enrollAll(provisioner, usernames));
        } catch (IllegalArgumentException e) {
            log.error(INVALID_ARGUMENTS_LOG, e.getMessage());
            log.error(USAGE_LOG);
        } catch (ConfigException | GeneralSecurityException e) {
            log.error(INVALID_CONFIG_LOG, e.getMessage());
            exitCode = EXIT_INVALID_CONFIG;
        }

        return exitCode;
    }

    private static List<Username> readUsernames(String[] args) {
        if (args.length <= FIRST_USERNAME_ARGUMENT) {
            throw new IllegalArgumentException(MISSING_ARGUMENTS_MESSAGE);
        }
        Set<Username> usernames = new LinkedHashSet<>();
        for (int index = FIRST_USERNAME_ARGUMENT; index < args.length; index++) {
            if (!usernames.add(Username.of(args[index]))) {
                throw new IllegalArgumentException(REPEATED_USERNAME_MESSAGE + args[index]);
            }
        }

        return new ArrayList<>(usernames);
    }

    private static void requireDifferentFiles(Path sqlFile, Path secretsFile) {
        if (sqlFile.toAbsolutePath().normalize().equals(secretsFile.toAbsolutePath().normalize())) {
            throw new IllegalArgumentException(SAME_OUTPUT_MESSAGE);
        }
    }

    private static List<TotpEnrollment> enrollAll(TotpProvisioner provisioner, List<Username> usernames)
            throws GeneralSecurityException {
        List<TotpEnrollment> enrollments = new ArrayList<>();
        for (Username username : usernames) {
            enrollments.add(provisioner.enroll(username));
        }

        return enrollments;
    }

    private static int writeEnrollments(Path sqlFile, Path secretsFile, List<TotpEnrollment> enrollments) {
        int exitCode = EXIT_OK;
        try {
            Files.write(sqlFile, sqlLinesOf(enrollments), StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW);
            writeSecretsOrRemoveSql(sqlFile, secretsFile, enrollments);
            log.info(DONE_LOG, enrollments.size(), sqlFile, secretsFile);
        } catch (IOException e) {
            log.error(WRITE_FAILED_LOG, e.getClass().getSimpleName(), e.getMessage());
            exitCode = EXIT_WRITE_FAILED;
        }

        return exitCode;
    }

    private static void writeSecretsOrRemoveSql(Path sqlFile, Path secretsFile, List<TotpEnrollment> enrollments)
            throws IOException {
        try {
            Files.write(secretsFile, secretLinesOf(enrollments), StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW);
        } catch (IOException e) {
            Files.deleteIfExists(sqlFile);
            throw e;
        }
    }

    private static List<String> sqlLinesOf(List<TotpEnrollment> enrollments) {
        List<String> lines = new ArrayList<>();
        lines.add(TotpEnrollment.SQL_USE_DATABASE);
        for (TotpEnrollment enrollment : enrollments) {
            lines.add(enrollment.toSqlStatement());
        }

        return lines;
    }

    private static List<String> secretLinesOf(List<TotpEnrollment> enrollments) {
        List<String> lines = new ArrayList<>();
        for (TotpEnrollment enrollment : enrollments) {
            lines.add(enrollment.toAuthenticatorLine());
        }

        return lines;
    }
}

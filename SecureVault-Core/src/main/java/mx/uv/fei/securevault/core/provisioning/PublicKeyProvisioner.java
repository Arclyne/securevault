package mx.uv.fei.securevault.core.provisioning;


import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import mx.uv.fei.securevault.core.domain.Username;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class PublicKeyProvisioner {

    public static final int EXIT_OK = 0;
    public static final int EXIT_USAGE = 1;
    public static final int EXIT_INVALID_CERTIFICATE = 2;
    public static final int EXIT_WRITE_FAILED = 3;
    public static final String CERTIFICATE_EXTENSION = ".cer";
    private static final Logger log = LoggerFactory.getLogger(PublicKeyProvisioner.class);
    private static final int SQL_FILE_ARGUMENT = 0;
    private static final int FIRST_CERTIFICATE_ARGUMENT = 1;
    private static final String USAGE_LOG = "Usage: PublicKeyProvisioner <sql-output> <username>.cer...";
    private static final String MISSING_ARGUMENTS_MESSAGE = "Expected an output file and at least one certificate";
    private static final String NOT_A_CERTIFICATE_MESSAGE = "Certificates must be named <username>.cer: ";
    private static final String REPEATED_USERNAME_MESSAGE = "Repeated username: ";
    private static final String INVALID_ARGUMENTS_LOG = "Invalid arguments: {}";
    private static final String INVALID_CERTIFICATE_LOG = "{} ({})";
    private static final String WRITE_FAILED_LOG = "Could not write the public keys ({}): {}";
    private static final String DONE_LOG = "Loaded {} public keys; SQL in {}";

    private PublicKeyProvisioner() {
    }

    public static void main(String[] args) {
        System.exit(run(args));
    }

    public static int run(String[] args) {
        int exitCode = EXIT_USAGE;
        try {
            Map<Username, Path> certificates = readCertificatePaths(args);
            Path sqlFile = Paths.get(args[SQL_FILE_ARGUMENT]);
            exitCode = write(sqlFile, enrollAll(certificates));
        } catch (IllegalArgumentException e) {
            log.error(INVALID_ARGUMENTS_LOG, e.getMessage());
            log.error(USAGE_LOG);
        } catch (InvalidCertificateException e) {
            log.error(INVALID_CERTIFICATE_LOG, e.getMessage(), e.getCause().getMessage());
            exitCode = EXIT_INVALID_CERTIFICATE;
        }

        return exitCode;
    }

    private static Map<Username, Path> readCertificatePaths(String[] args) {
        if (args.length <= FIRST_CERTIFICATE_ARGUMENT) {
            throw new IllegalArgumentException(MISSING_ARGUMENTS_MESSAGE);
        }
        Map<Username, Path> certificates = new LinkedHashMap<>();
        for (int index = FIRST_CERTIFICATE_ARGUMENT; index < args.length; index++) {
            Path file = Paths.get(args[index]);
            if (certificates.put(usernameOf(file), file) != null) {
                throw new IllegalArgumentException(REPEATED_USERNAME_MESSAGE + args[index]);
            }
        }

        return certificates;
    }

    private static Username usernameOf(Path file) {
        Path fileName = file.getFileName();
        if (fileName == null || !fileName.toString().endsWith(CERTIFICATE_EXTENSION)) {
            throw new IllegalArgumentException(NOT_A_CERTIFICATE_MESSAGE + file);
        }
        String name = fileName.toString();

        return Username.of(name.substring(0, name.length() - CERTIFICATE_EXTENSION.length()));
    }

    private static List<PublicKeyEnrollment> enrollAll(Map<Username, Path> certificates)
            throws InvalidCertificateException {
        List<PublicKeyEnrollment> enrollments = new ArrayList<>();
        for (Map.Entry<Username, Path> certificate : certificates.entrySet()) {
            enrollments.add(enroll(certificate.getKey(), certificate.getValue()));
        }

        return enrollments;
    }

    private static PublicKeyEnrollment enroll(Username username, Path file) throws InvalidCertificateException {
        PublicKeyEnrollment enrollment;
        try {
            enrollment = new PublicKeyEnrollment(username, UserCertificateReader.read(file, username));
        } catch (IOException | GeneralSecurityException e) {
            throw new InvalidCertificateException(file, e);
        }

        return enrollment;
    }

    private static int write(Path sqlFile, List<PublicKeyEnrollment> enrollments) {
        int exitCode = EXIT_OK;
        try {
            Files.write(sqlFile, sqlLinesOf(enrollments), StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW);
            log.info(DONE_LOG, enrollments.size(), sqlFile);
        } catch (IOException e) {
            log.error(WRITE_FAILED_LOG, e.getClass().getSimpleName(), e.getMessage());
            exitCode = EXIT_WRITE_FAILED;
        }

        return exitCode;
    }

    private static List<String> sqlLinesOf(List<PublicKeyEnrollment> enrollments) {
        List<String> lines = new ArrayList<>();
        lines.add(TotpEnrollment.SQL_USE_DATABASE);
        for (PublicKeyEnrollment enrollment : enrollments) {
            lines.add(enrollment.toSqlStatement());
        }
        for (PublicKeyEnrollment enrollment : enrollments) {
            lines.add(enrollment.toCheckStatement());
        }

        return lines;
    }
}

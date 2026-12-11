package mx.uv.fei.securevault.core.security;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.TotpCode;
import org.junit.jupiter.api.Test;


public class TotpVerifierTest {

    private static final long RFC_TIME_59 = 59L;
    private static final long RFC_TIME_1111111109 = 1111111109L;
    private static final long RFC_TIME_1111111111 = 1111111111L;
    private static final long RFC_TIME_1234567890 = 1234567890L;
    private static final long RFC_TIME_2000000000 = 2000000000L;
    private static final long RFC_TIME_20000000000 = 20000000000L;
    private static final String RFC_CODE_59 = "287082";
    private static final String RFC_CODE_1111111109 = "081804";
    private static final String RFC_CODE_1111111111 = "050471";
    private static final String RFC_CODE_1234567890 = "005924";
    private static final String RFC_CODE_2000000000 = "279037";
    private static final String RFC_CODE_20000000000 = "353130";
    private static final Instant NOW = Instant.ofEpochSecond(RFC_TIME_1111111109);
    private static final long CURRENT_STEP = TotpVerifier.stepAt(NOW);
    private static final long TWO_STEPS = 2L;

    private final TotpVerifier verifier = new TotpVerifier();

    @Test
    public void generate_RfcTime59_ReturnsRfcCode() throws Exception {
        assertEquals(RFC_CODE_59, codeAtEpochSecond(RFC_TIME_59));
    }

    @Test
    public void generate_RfcTime1111111109_ReturnsRfcCode() throws Exception {
        assertEquals(RFC_CODE_1111111109, codeAtEpochSecond(RFC_TIME_1111111109));
    }

    @Test
    public void generate_RfcTime1111111111_ReturnsRfcCode() throws Exception {
        assertEquals(RFC_CODE_1111111111, codeAtEpochSecond(RFC_TIME_1111111111));
    }

    @Test
    public void generate_RfcTime1234567890_ReturnsRfcCodeWithLeadingZeros() throws Exception {
        assertEquals(RFC_CODE_1234567890, codeAtEpochSecond(RFC_TIME_1234567890));
    }

    @Test
    public void generate_RfcTime2000000000_ReturnsRfcCode() throws Exception {
        assertEquals(RFC_CODE_2000000000, codeAtEpochSecond(RFC_TIME_2000000000));
    }

    @Test
    public void generate_RfcTime20000000000_ReturnsRfcCode() throws Exception {
        assertEquals(RFC_CODE_20000000000, codeAtEpochSecond(RFC_TIME_20000000000));
    }

    @Test
    public void matchingStep_CurrentCode_ReturnsCurrentStep() throws Exception {
        assertEquals(Optional.of(CURRENT_STEP), matchingStepOf(CURRENT_STEP));
    }

    @Test
    public void matchingStep_PreviousStepCode_ReturnsPreviousStep() throws Exception {
        long previousStep = CURRENT_STEP - TotpVerifier.ALLOWED_DRIFT_STEPS;

        assertEquals(Optional.of(previousStep), matchingStepOf(previousStep));
    }

    @Test
    public void matchingStep_NextStepCode_ReturnsNextStep() throws Exception {
        long nextStep = CURRENT_STEP + TotpVerifier.ALLOWED_DRIFT_STEPS;

        assertEquals(Optional.of(nextStep), matchingStepOf(nextStep));
    }

    @Test
    public void matchingStep_CodeTwoStepsOld_ReturnsEmpty() throws Exception {
        assertEquals(Optional.empty(), matchingStepOf(CURRENT_STEP - TWO_STEPS));
    }

    @Test
    public void matchingStep_CodeTwoStepsAhead_ReturnsEmpty() throws Exception {
        assertEquals(Optional.empty(), matchingStepOf(CURRENT_STEP + TWO_STEPS));
    }

    private String codeAtEpochSecond(long epochSecond) throws Exception {
        return verifier.generate(TestTotp.secret(), TotpVerifier.stepAt(Instant.ofEpochSecond(epochSecond)));
    }

    private Optional<Long> matchingStepOf(long codeStep) throws Exception {
        TotpCode code = TotpCode.of(verifier.generate(TestTotp.secret(), codeStep));

        return verifier.matchingStep(TestTotp.secret(), code, NOW);
    }
}

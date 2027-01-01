package site.zzrbk.plugin.captcha;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Field;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;

@ExtendWith(OutputCaptureExtension.class)
class GeetestVerifierTest {

    @Test
    void doesNotLogCompleteProviderResponse(CapturedOutput output) {
        GeetestVerifier verifier = new GeetestVerifier();
        String sensitiveValue = "sensitive-lot-number";
        String response = "{\"status\":\"success\",\"result\":\"success\","
            + "\"captcha_args\":{\"lot_number\":\""
            + sensitiveValue + "\"}}";

        assertThat(verifier.parseResponse(response)).isTrue();
        assertThat(output.getAll()).doesNotContain(sensitiveValue);
    }

    @Test
    void logsFailureReasonButNeverTokens(CapturedOutput output) {
        GeetestVerifier verifier = new GeetestVerifier();
        String response = "{\"status\":\"success\",\"result\":\"fail\",\"reason\":\"pass_token used\","
            + "\"captcha_args\":{\"pass_token\":\"secret-pass-token\"}}";

        assertThat(verifier.parseResponse(response)).isFalse();
        assertThat(output.getAll()).contains("pass_token used");
        assertThat(output.getAll()).doesNotContain("secret-pass-token");
    }

    @Test
    void extractsFailureReason() {
        GeetestVerifier verifier = new GeetestVerifier();
        assertThat(verifier.failureReason("{\"result\":\"fail\",\"reason\":\"sign_token invalid\"}"))
            .isEqualTo("sign_token invalid");
        assertThat(verifier.failureReason("not json")).isEmpty();
    }

    @Test
    void rejectsMalformedResponse() {
        GeetestVerifier verifier = new GeetestVerifier();
        assertThat(verifier.parseResponse("not json")).isFalse();
    }

    @Test
    void followsOfficialResponseRules() {
        GeetestVerifier verifier = new GeetestVerifier();
        // 官方：status=error 是请求级错误，即便 result 字段缺失也不能算通过
        assertThat(verifier.parseResponse("{\"status\":\"error\",\"code\":\"-50005\","
            + "\"msg\":\"illegal gen_time\"}")).isFalse();
        // 官方：极验主动放行不等于正常验证通过
        assertThat(verifier.parseResponse("{\"status\":\"success\",\"result\":\"success\","
            + "\"reason\":\"bypass status\"}")).isFalse();
        // 缺少 status 的异常响应不能判为通过
        assertThat(verifier.parseResponse("{\"result\":\"success\"}")).isFalse();
    }

    @Test
    void validatesCaptchaIdFormat() {
        assertThat(GeetestVerifier.validCaptchaId("0123456789abcdef0123456789abcdef")).isTrue();
        assertThat(GeetestVerifier.validCaptchaId("ABCDEF0123456789ABCDEF0123456789")).isTrue();
        assertThat(GeetestVerifier.validCaptchaId("")).isFalse();
        assertThat(GeetestVerifier.validCaptchaId("too-short")).isFalse();
        assertThat(GeetestVerifier.validCaptchaId(null)).isFalse();
    }

    @Test
    void diagnosesRequestLevelError() {
        String result = GeetestVerifier.diagnose("{\"status\":\"error\",\"code\":\"-50103\","
            + "\"msg\":\"not captcha\"}");
        assertThat(result).contains("-50103").contains("not captcha");
    }

    @Test
    void diagnosesValidationFailure() {
        String result = GeetestVerifier.diagnose("{\"status\":\"success\",\"result\":\"fail\","
            + "\"reason\":\"pass_token used\"}");
        assertThat(result).contains("pass_token used");
    }

    @Test
    void diagnosesNonJsonResponse() {
        assertThat(GeetestVerifier.diagnose("unsupported node"))
            .contains("不是有效 JSON");
    }

    @Test
    void diagnosesPassTokenErrorPrecisely() {
        String result = GeetestVerifier.diagnose("{\"status\":\"success\",\"result\":\"fail\","
            + "\"reason\":\"pass_token error\"}");
        assertThat(result).contains("pass_token error")
            .contains("不配套")
            .contains("刷新登录页");
    }

    @Test
    void diagnosesExpiredAndSignTokenFailures() {
        assertThat(GeetestVerifier.diagnose("{\"status\":\"success\",\"result\":\"fail\","
            + "\"reason\":\"pass_token expire\"}")).contains("凭证已过期");
        assertThat(GeetestVerifier.diagnose("{\"status\":\"success\",\"result\":\"fail\","
            + "\"reason\":\"sign_token invalid\"}")).contains("Captcha Key");
        assertThat(GeetestVerifier.diagnose("{\"status\":\"success\",\"result\":\"fail\","
            + "\"reason\":\"lot_number not match\"}")).contains("流水号");
    }

    @Test
    void diagnosesBypassStatus() {
        assertThat(GeetestVerifier.diagnose("{\"status\":\"success\",\"result\":\"success\","
            + "\"reason\":\"bypass status\"}")).contains("主动放行");
    }

    @Test
    void duplicateSubmissionForcesResetWithoutCallingGeetest() throws Exception {
        Field field = GeetestVerifier.class.getDeclaredField("SEEN_LOT_NUMBERS");
        field.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, Long> seen = (Map<String, Long>) field.get(null);
        String lot = "duplicate-lot-" + System.nanoTime();
        seen.put(lot, System.currentTimeMillis() - 13000);

        GeetestVerifier verifier = new GeetestVerifier();
        CaptchaSetting setting = new CaptchaSetting();
        setting.setProvider("geetest");
        setting.setGeetestId("0123456789abcdef0123456789abcdef");
        setting.setGeetestKey("test-key");

        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body("lot_number=" + lot + "&captcha_output=out"
                    + "&pass_token=pass&gen_time=1700000000"));

        assertThat(verifier.verify(exchange, setting).block()).isFalse();
        assertThat(exchange.getAttributes().get(CaptchaWebFilter.FORCE_RESET_KEY))
            .isEqualTo(Boolean.TRUE);
        String reason = (String) exchange.getAttributes()
            .get(CaptchaWebFilter.DIAGNOSTIC_KEY);
        assertThat(reason).contains("13").contains("重复提交")
            .contains("重新完成人机验证");
        assertThat(GeetestVerifier.duplicateDiagnostic(13)).contains("强制重置验证");
    }

    @Test
    void staleCredentialResubmissionGetsAccurateDiagnostic() throws Exception {
        Field field = GeetestVerifier.class.getDeclaredField("SEEN_LOT_NUMBERS");
        field.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, Long> seen = (Map<String, Long>) field.get(null);
        String lot = "stale-lot-" + System.nanoTime();
        seen.put(lot, System.currentTimeMillis() - 1091000L);

        GeetestVerifier verifier = new GeetestVerifier();
        CaptchaSetting setting = new CaptchaSetting();
        setting.setProvider("geetest");
        setting.setGeetestId("0123456789abcdef0123456789abcdef");
        setting.setGeetestKey("test-key");
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body("lot_number=" + lot + "&captcha_output=out"
                    + "&pass_token=pass&gen_time=1700000000"));

        assertThat(verifier.verify(exchange, setting).block()).isFalse();
        assertThat(exchange.getAttributes().get(CaptchaWebFilter.FORCE_RESET_KEY))
            .isEqualTo(Boolean.TRUE);
        String reason = (String) exchange.getAttributes()
            .get(CaptchaWebFilter.DIAGNOSTIC_KEY);
        assertThat(reason).contains("旧凭证").contains("分钟前").contains("刷新登录页");
        assertThat(GeetestVerifier.staleCredentialDiagnostic(1091))
            .contains("18 分钟前").contains("长时间未刷新");
    }

    @Test
    void detectsWhenProviderSaysCredentialWasConsumed() {
        assertThat(GeetestVerifier.requiresReset(
            "{\"result\":\"fail\",\"reason\":\"pass_token used\"}")).isTrue();
        assertThat(GeetestVerifier.requiresReset(
            "{\"result\":\"fail\",\"reason\":\"pass_token expire\"}")).isTrue();
        assertThat(GeetestVerifier.requiresReset(
            "{\"result\":\"fail\",\"reason\":\"lot_number not match\"}")).isTrue();
        assertThat(GeetestVerifier.requiresReset(
            "{\"result\":\"fail\",\"reason\":\"sign_token invalid\"}")).isFalse();
        assertThat(GeetestVerifier.requiresReset("not json")).isFalse();
    }

    @Test
    void diagnosisNeverLeaksCaptchaArgs() {
        String secret = "secret-pass-token-xyz";
        String result = GeetestVerifier.diagnose("{\"status\":\"success\",\"result\":\"fail\","
            + "\"reason\":\"pass_token used\",\"captcha_args\":{\"pass_token\":\"" + secret + "\"}}");
        assertThat(result).doesNotContain(secret);
        assertThat(result).contains("pass_token used");
    }
}

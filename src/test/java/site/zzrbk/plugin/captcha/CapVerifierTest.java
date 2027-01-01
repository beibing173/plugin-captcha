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
class CapVerifierTest {

    @Test
    void followsOfficialSiteverifyRules() {
        CapVerifier verifier = new CapVerifier();
        assertThat(verifier.parseResponse("{\"success\":true}")).isTrue();
        assertThat(verifier.parseResponse("{\"success\":false,\"error\":\"token already used\"}"))
            .isFalse();
        assertThat(verifier.parseResponse("{}")).isFalse();
        assertThat(verifier.parseResponse("not json")).isFalse();
    }

    @Test
    void neverLogsTokens(CapturedOutput output) {
        CapVerifier verifier = new CapVerifier();
        String secret = "very-secret-cap-token-value";
        assertThat(verifier.parseResponse("{\"success\":false,\"error\":\"invalid token\","
            + "\"response\":\"" + secret + "\"}")).isFalse();
        assertThat(output.getAll()).doesNotContain(secret);
    }

    @Test
    void diagnosesCommonErrors() {
        assertThat(CapVerifier.diagnose("{\"success\":false,\"error\":\"invalid secret\"}"))
            .contains("Secret Key").contains("ADMIN_KEY");
        assertThat(CapVerifier.diagnose("{\"success\":false,\"error\":\"token expired\"}"))
            .contains("已过期");
        assertThat(CapVerifier.diagnose("{\"success\":false,\"error\":\"token already used\"}"))
            .contains("重复提交");
        assertThat(CapVerifier.diagnose("<html>blocked</html>"))
            .contains("不是有效 JSON");
    }

    @Test
    void diagnosisNeverLeaksToken() {
        String secret = "cap-super-secret-token";
        assertThat(CapVerifier.diagnose("{\"success\":false,\"error\":\"invalid token\","
            + "\"token\":\"" + secret + "\"}")).doesNotContain(secret);
    }

    @Test
    void requiresResetForConsumedOrExpiredTokens() {
        assertThat(CapVerifier.requiresReset(
            "{\"success\":false,\"error\":\"token already used\"}")).isTrue();
        assertThat(CapVerifier.requiresReset(
            "{\"success\":false,\"error\":\"token expired\"}")).isTrue();
        assertThat(CapVerifier.requiresReset(
            "{\"success\":false,\"error\":\"invalid secret\"}")).isFalse();
        assertThat(CapVerifier.requiresReset("not json")).isFalse();
    }

    @Test
    void fingerprintIsStableAndHidesToken() {
        String token = "cap-token-abcdef-1234567890";
        assertThat(CapVerifier.fingerprint(token)).isEqualTo(CapVerifier.fingerprint(token));
        assertThat(CapVerifier.fingerprint(token)).doesNotContain(token);
        assertThat(CapVerifier.fingerprint(token)).hasSize(32);
    }

    @Test
    void validatesCapEndpointAndWidgetScriptUrl() {
        CaptchaSetting setting = new CaptchaSetting();
        assertThat(setting.getValidatedCapApiEndpoint()).isEmpty();
        assertThat(setting.getValidatedCapWidgetScriptUrl(CapVerifier.DEFAULT_WIDGET_SCRIPT))
            .isEqualTo(CapVerifier.DEFAULT_WIDGET_SCRIPT);

        setting.setCapApiEndpoint("  https://cap.example.com/sitekey  ");
        setting.setCapWidgetScriptUrl(" https://cdn.example.com/widget.js ");
        assertThat(setting.getValidatedCapApiEndpoint())
            .isEqualTo("https://cap.example.com/sitekey/");
        assertThat(setting.getValidatedCapWidgetScriptUrl(CapVerifier.DEFAULT_WIDGET_SCRIPT))
            .isEqualTo("https://cdn.example.com/widget.js");

        setting.setCapApiEndpoint("javascript:alert(1)");
        setting.setCapWidgetScriptUrl("javascript:alert(1)");
        assertThat(setting.getValidatedCapApiEndpoint()).isEmpty();
        assertThat(setting.getValidatedCapWidgetScriptUrl(CapVerifier.DEFAULT_WIDGET_SCRIPT))
            .isEqualTo(CapVerifier.DEFAULT_WIDGET_SCRIPT);
    }

    @Test
    void missingTokenIsDiagnosedWithoutNetworkCall() {
        CapVerifier verifier = new CapVerifier();
        CaptchaSetting setting = capSetting();
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body("username=admin"));

        assertThat(verifier.verify(exchange, setting).block()).isFalse();
        assertThat((String) exchange.getAttributes().get(CaptchaWebFilter.DIAGNOSTIC_KEY))
            .contains("没有 Cap 令牌");
        assertThat(exchange.getAttributes().get(CaptchaWebFilter.FORCE_RESET_KEY)).isNull();
    }

    @Test
    void unconfiguredEndpointIsDiagnosedWithoutNetworkCall() {
        CapVerifier verifier = new CapVerifier();
        CaptchaSetting setting = new CaptchaSetting();
        setting.setProvider("cap");
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body("cap-token=some-token"));

        assertThat(verifier.verify(exchange, setting).block()).isFalse();
        assertThat((String) exchange.getAttributes().get(CaptchaWebFilter.DIAGNOSTIC_KEY))
            .contains("Secret Key").contains("ADMIN_KEY");
    }

    @Test
    void duplicateTokenForcesResetWithoutCallingCapd() throws Exception {
        Field field = CapVerifier.class.getDeclaredField("SEEN_TOKENS");
        field.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, Long> seen = (Map<String, Long>) field.get(null);
        String token = "duplicate-cap-token-" + System.nanoTime();
        seen.put(CapVerifier.fingerprint(token), System.currentTimeMillis() - 13000);

        CapVerifier verifier = new CapVerifier();
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body("cap-token=" + token));

        assertThat(verifier.verify(exchange, capSetting()).block()).isFalse();
        assertThat(exchange.getAttributes().get(CaptchaWebFilter.FORCE_RESET_KEY))
            .isEqualTo(Boolean.TRUE);
        assertThat((String) exchange.getAttributes().get(CaptchaWebFilter.DIAGNOSTIC_KEY))
            .contains("13").contains("重复提交").contains("重新完成人机验证");
        assertThat(CapVerifier.duplicateTokenDiagnostic(13)).contains("强制重置验证");
    }

    @Test
    void staleTokenGetsAccurateDiagnostic() throws Exception {
        Field field = CapVerifier.class.getDeclaredField("SEEN_TOKENS");
        field.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, Long> seen = (Map<String, Long>) field.get(null);
        String token = "stale-cap-token-" + System.nanoTime();
        seen.put(CapVerifier.fingerprint(token), System.currentTimeMillis() - 1091000L);

        CapVerifier verifier = new CapVerifier();
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body("cap-token=" + token));

        assertThat(verifier.verify(exchange, capSetting()).block()).isFalse();
        assertThat(exchange.getAttributes().get(CaptchaWebFilter.FORCE_RESET_KEY))
            .isEqualTo(Boolean.TRUE);
        assertThat((String) exchange.getAttributes().get(CaptchaWebFilter.DIAGNOSTIC_KEY))
            .contains("旧令牌").contains("分钟前");
    }

    private static CaptchaSetting capSetting() {
        CaptchaSetting setting = new CaptchaSetting();
        setting.setProvider("cap");
        setting.setCapApiEndpoint("https://cap.example.com/sitekey/");
        setting.setCapSecretKey("sk-test-secret");
        return setting;
    }
}

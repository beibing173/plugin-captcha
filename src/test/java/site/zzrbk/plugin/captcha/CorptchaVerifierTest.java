package site.zzrbk.plugin.captcha;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;

@ExtendWith(OutputCaptureExtension.class)
class CorptchaVerifierTest {

    @Test
    void followsOfficialVerifyRules() {
        CorptchaVerifier verifier = new CorptchaVerifier();
        assertThat(verifier.parseResponse("{\"success\":true,\"riskLevel\":\"low\"}")).isTrue();
        assertThat(verifier.parseResponse("{\"success\":false,\"errorCode\":\"TOKEN_NOT_FOUND\"}"))
            .isFalse();
        // 字符串 "true" 不是布尔 true，不能放行
        assertThat(verifier.parseResponse("{\"success\":\"true\"}")).isFalse();
        assertThat(verifier.parseResponse("{}")).isFalse();
        assertThat(verifier.parseResponse("<html>blocked</html>")).isFalse();
    }

    @Test
    void diagnosesEveryOfficialErrorCode() {
        assertThat(CorptchaVerifier.diagnose(401, "{\"errorCode\":\"UNAUTHORIZED\"}"))
            .contains("Secret").contains("Bearer");
        assertThat(CorptchaVerifier.diagnose(400, "{\"errorCode\":\"TOKEN_NOT_FOUND\"}"))
            .contains("重复提交").contains("强制重置");
        assertThat(CorptchaVerifier.diagnose(400, "{\"errorCode\":\"TOKEN_EXPIRED\"}"))
            .contains("已过期");
        assertThat(CorptchaVerifier.diagnose(400, "{\"errorCode\":\"TOKEN_SITE_MISMATCH\"}"))
            .contains("Site ID");
        assertThat(CorptchaVerifier.diagnose(400, "{\"errorCode\":\"TOKEN_PURPOSE_MISMATCH\"}"))
            .contains("场景标识");
        assertThat(CorptchaVerifier.diagnose(400, "{\"errorCode\":\"REQUEST_VALIDATION_FAILED\"}"))
            .contains("cpt_");
        assertThat(CorptchaVerifier.diagnose(403, "{\"errorCode\":\"SITE_DISABLED\"}"))
            .contains("停用");
        assertThat(CorptchaVerifier.diagnose(429, "{\"errorCode\":\"QUOTA_EXCEEDED\"}"))
            .contains("额度");
        assertThat(CorptchaVerifier.diagnose(200, "{}"))
            .contains("缺少 success=true");
        assertThat(CorptchaVerifier.diagnose(502, "<html>bad gateway</html>"))
            .contains("UNKNOWN");
    }

    @Test
    void requiresResetForConsumedOrExpiredTokens() {
        assertThat(CorptchaVerifier.requiresReset(
            "{\"errorCode\":\"TOKEN_NOT_FOUND\"}")).isTrue();
        assertThat(CorptchaVerifier.requiresReset(
            "{\"errorCode\":\"TOKEN_EXPIRED\"}")).isTrue();
        assertThat(CorptchaVerifier.requiresReset(
            "{\"errorCode\":\"UNAUTHORIZED\"}")).isFalse();
        assertThat(CorptchaVerifier.requiresReset("not json")).isFalse();
    }

    @Test
    void fingerprintAndDiagnosticsNeverLeakToken(CapturedOutput output) {
        String token = "cpt-secret-token-do-not-log-1234567890";
        assertThat(CorptchaVerifier.fingerprint(token))
            .isEqualTo(CorptchaVerifier.fingerprint(token))
            .hasSize(32)
            .doesNotContain(token);
        assertThat(CorptchaVerifier.diagnose(400,
            "{\"errorCode\":\"UNKNOWN_CODE\",\"token\":\"" + token + "\"}"))
            .doesNotContain(token);
        assertThat(CorptchaVerifier.duplicateTokenDiagnostic(13)).doesNotContain(token);
        assertThat(output.getAll()).doesNotContain(token);
    }

    @Test
    void purposeMappingMatchesFrontEnd() {
        assertThat(CorptchaVerifier.purposeFor("/login")).isEqualTo("login");
        assertThat(CorptchaVerifier.purposeFor("/registration")).isEqualTo("register");
        assertThat(CorptchaVerifier.purposeFor("/register")).isEqualTo("register");
        assertThat(CorptchaVerifier.purposeFor("/signup")).isEqualTo("register");
        assertThat(CorptchaVerifier.purposeFor(null)).isEqualTo("login");
    }

    @Test
    void validatesCorptchaUrlsAndSiteKey() {
        CaptchaSetting setting = new CaptchaSetting();
        assertThat(setting.getValidatedCorptchaApiBaseUrl(CorptchaVerifier.DEFAULT_API_BASE))
            .isEqualTo(CorptchaVerifier.DEFAULT_API_BASE);
        assertThat(setting.getValidatedCorptchaWidgetScriptUrl(
            CorptchaVerifier.DEFAULT_WIDGET_SCRIPT))
            .isEqualTo(CorptchaVerifier.DEFAULT_WIDGET_SCRIPT);
        assertThat(setting.getTrimmedCorptchaSiteKey()).isEmpty();

        setting.setCorptchaSiteKey("  cpt_abc123 \n");
        setting.setCorptchaApiBaseUrl(" https://cap.example.com/// ");
        setting.setCorptchaWidgetScriptUrl(" https://cdn.example.com/widget.js ");
        assertThat(setting.getTrimmedCorptchaSiteKey()).isEqualTo("cpt_abc123");
        assertThat(setting.getValidatedCorptchaApiBaseUrl(CorptchaVerifier.DEFAULT_API_BASE))
            .isEqualTo("https://cap.example.com");
        assertThat(setting.getValidatedCorptchaWidgetScriptUrl(
            CorptchaVerifier.DEFAULT_WIDGET_SCRIPT))
            .isEqualTo("https://cdn.example.com/widget.js");

        setting.setCorptchaApiBaseUrl("javascript:alert(1)");
        setting.setCorptchaWidgetScriptUrl("data:text/javascript,alert(1)");
        assertThat(setting.getValidatedCorptchaApiBaseUrl(CorptchaVerifier.DEFAULT_API_BASE))
            .isEqualTo(CorptchaVerifier.DEFAULT_API_BASE);
        assertThat(setting.getValidatedCorptchaWidgetScriptUrl(
            CorptchaVerifier.DEFAULT_WIDGET_SCRIPT))
            .isEqualTo(CorptchaVerifier.DEFAULT_WIDGET_SCRIPT);
    }

    @Test
    void missingTokenIsDiagnosedWithoutNetworkCall() {
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body("username=admin"));
        assertThat(new CorptchaVerifier().verify(exchange, corptchaSetting()).block()).isFalse();
        assertThat((String) exchange.getAttributes().get(CaptchaWebFilter.DIAGNOSTIC_KEY))
            .contains("没有 Corptcha 令牌").contains("corptcha-token");
        assertThat(exchange.getAttributes().get(CaptchaWebFilter.FORCE_RESET_KEY)).isNull();
    }

    @Test
    void unconfiguredSiteIsDiagnosedWithoutNetworkCall() {
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body("corptcha-token=some-token"));
        assertThat(new CorptchaVerifier().verify(exchange, new CaptchaSetting()).block())
            .isFalse();
        assertThat((String) exchange.getAttributes().get(CaptchaWebFilter.DIAGNOSTIC_KEY))
            .contains("Site ID").contains("Secret");
    }

    @Test
    void duplicateTokenForcesResetWithoutCallingService() throws Exception {
        Field field = CorptchaVerifier.class.getDeclaredField("SEEN_TOKENS");
        field.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, Long> seen = (Map<String, Long>) field.get(null);
        String token = "duplicate-corptcha-token-" + System.nanoTime();
        seen.put(CorptchaVerifier.fingerprint(token), System.currentTimeMillis() - 12000);

        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body("corptcha-token=" + token));
        assertThat(new CorptchaVerifier().verify(exchange, corptchaSetting()).block()).isFalse();
        assertThat(exchange.getAttributes().get(CaptchaWebFilter.FORCE_RESET_KEY))
            .isEqualTo(Boolean.TRUE);
        assertThat((String) exchange.getAttributes().get(CaptchaWebFilter.DIAGNOSTIC_KEY))
            .contains("12").contains("重复提交").contains("重新完成人机验证");
        assertThat(CorptchaVerifier.duplicateTokenDiagnostic(12)).contains("强制重置验证");
    }

    @Test
    void staleTokenGetsAccurateDiagnostic() throws Exception {
        Field field = CorptchaVerifier.class.getDeclaredField("SEEN_TOKENS");
        field.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, Long> seen = (Map<String, Long>) field.get(null);
        String token = "stale-corptcha-token-" + System.nanoTime();
        seen.put(CorptchaVerifier.fingerprint(token), System.currentTimeMillis() - 1091000L);

        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body("corptcha-token=" + token));
        assertThat(new CorptchaVerifier().verify(exchange, corptchaSetting()).block()).isFalse();
        assertThat(exchange.getAttributes().get(CaptchaWebFilter.FORCE_RESET_KEY))
            .isEqualTo(Boolean.TRUE);
        assertThat((String) exchange.getAttributes().get(CaptchaWebFilter.DIAGNOSTIC_KEY))
            .contains("旧令牌").contains("分钟前");
    }

    @Test
    void unreachableServiceGivesActionableDiagnostic() {
        CaptchaSetting setting = corptchaSetting();
        // 本地不可达端口，避免测试真的访问外部服务
        setting.setCorptchaApiBaseUrl("http://127.0.0.1:1");
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body("corptcha-token=fresh-token-" + System.nanoTime()));

        assertThat(new CorptchaVerifier().verify(exchange, setting).block()).isFalse();
        assertThat((String) exchange.getAttributes().get(CaptchaWebFilter.DIAGNOSTIC_KEY))
            .contains("无法连通 Corptcha").contains("Halo 服务器");
    }

    @Test
    void acceptsEvery2xxSuccessStatus() {
        // 文档写 200、线上实测 201，社区也反映状态码不统一：一律兼容 2xx
        CorptchaVerifier verifier = new CorptchaVerifier();
        for (int status : new int[]{200, 201, 202, 203, 206, 299}) {
            MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/login"));
            assertThat(verifier.evaluate(exchange, status,
                "{\"success\":true,\"riskLevel\":\"low\"}"))
                .as("HTTP " + status + " 应当放行").isTrue();
            assertThat(exchange.getAttributes().get(CaptchaWebFilter.DIAGNOSTIC_KEY))
                .as("HTTP " + status + " 不应产生排障信息").isNull();
        }
        for (int status : new int[]{199, 300, 301, 400, 401, 429, 500, 502}) {
            MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/login"));
            assertThat(verifier.evaluate(exchange, status, "{\"success\":true}"))
                .as("HTTP " + status + " 不能放行").isFalse();
        }
    }

    @Test
    void twoXxWithoutStrictBooleanSuccessIsStillRejected() {
        CorptchaVerifier verifier = new CorptchaVerifier();
        assertThat(verifier.parseResponse("{\"success\":\"true\"}")).isFalse();
        assertThat(verifier.parseResponse("{\"success\":true,\"errorCode\":\"UNKNOWN\"}"))
            .isFalse();
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.post("/login"));
        assertThat(verifier.evaluate(exchange, 201, "{}")).isFalse();
        assertThat((String) exchange.getAttributes().get(CaptchaWebFilter.DIAGNOSTIC_KEY))
            .contains("缺少 success=true").contains("201");
    }

    @Test
    void http201CreatedSuccessResponsePassesEndToEnd() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicReference<String> authorization = new AtomicReference<>();
        AtomicReference<String> requestBody = new AtomicReference<>();
        server.createContext("/v1/verify", http -> {
            authorization.set(http.getRequestHeaders().getFirst("Authorization"));
            requestBody.set(new String(http.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{\"success\":true,\"riskLevel\":\"low\"}"
                .getBytes(StandardCharsets.UTF_8);
            http.getResponseHeaders().set("Content-Type", "application/json");
            http.sendResponseHeaders(201, out.length);
            try (OutputStream os = http.getResponseBody()) {
                os.write(out);
            }
        });
        server.start();
        try {
            CaptchaSetting setting = corptchaSetting();
            setting.setCorptchaApiBaseUrl(
                "http://127.0.0.1:" + server.getAddress().getPort());
            String token = "fresh-201-token-" + System.nanoTime();
            MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/login")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body("corptcha-token=" + token));

            assertThat(new CorptchaVerifier().verify(exchange, setting).block()).isTrue();
            assertThat(authorization.get()).isEqualTo("Bearer cpt-test-secret");
            assertThat(requestBody.get()).contains("\"purpose\":\"login\"")
                .contains("\"siteKey\":\"cpt_test_site_key\"").contains(token);
            assertThat(exchange.getAttributes().get(CaptchaWebFilter.DIAGNOSTIC_KEY)).isNull();
            assertThat(exchange.getAttributes().get(CaptchaWebFilter.FORCE_RESET_KEY)).isNull();
        } finally {
            server.stop(0);
        }
    }

    @Test
    void http201WithErrorCodeForcesResetEndToEnd() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/verify", http -> {
            byte[] out = "{\"success\":false,\"errorCode\":\"TOKEN_NOT_FOUND\"}"
                .getBytes(StandardCharsets.UTF_8);
            http.getResponseHeaders().set("Content-Type", "application/json");
            http.sendResponseHeaders(201, out.length);
            try (OutputStream os = http.getResponseBody()) {
                os.write(out);
            }
        });
        server.start();
        try {
            CaptchaSetting setting = corptchaSetting();
            setting.setCorptchaApiBaseUrl(
                "http://127.0.0.1:" + server.getAddress().getPort());
            MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/login")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body("corptcha-token=used-token-" + System.nanoTime()));

            assertThat(new CorptchaVerifier().verify(exchange, setting).block()).isFalse();
            assertThat(exchange.getAttributes().get(CaptchaWebFilter.FORCE_RESET_KEY))
                .isEqualTo(Boolean.TRUE);
            assertThat((String) exchange.getAttributes().get(CaptchaWebFilter.DIAGNOSTIC_KEY))
                .contains("重复提交").contains("201");
        } finally {
            server.stop(0);
        }
    }

    private static CaptchaSetting corptchaSetting() {
        CaptchaSetting setting = new CaptchaSetting();
        setting.setProvider("corptcha");
        setting.setCorptchaSiteKey("cpt_test_site_key");
        setting.setCorptchaSecret("cpt-test-secret");
        return setting;
    }
}

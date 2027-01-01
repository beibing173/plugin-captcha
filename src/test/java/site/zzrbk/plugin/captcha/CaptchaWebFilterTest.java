package site.zzrbk.plugin.captcha;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import run.halo.app.plugin.ReactiveSettingFetcher;

class CaptchaWebFilterTest {

    @ParameterizedTest
    @ValueSource(strings = {"/login", "/registration"})
    void acceptsSixCharacterCaptchaOnAuthenticationPaths(String path) {
        ReactiveSettingFetcher settingFetcher = mock(ReactiveSettingFetcher.class);
        CaptchaSetting setting = localSetting(6);
        when(settingFetcher.fetch(eq(CaptchaSetting.GROUP), eq(CaptchaSetting.class)))
            .thenReturn(Mono.just(setting));

        CaptchaCodeStore codeStore = new CaptchaCodeStore();
        try {
            String token = CaptchaCodeStore.generateToken();
            String code = "ABCDEF";
            codeStore.store(token, code);

            CaptchaWebFilter filter = new CaptchaWebFilter(
                settingFetcher,
                List.of(new LocalCaptchaVerifier(codeStore)),
                codeStore
            );
            MockServerHttpRequest request = MockServerHttpRequest.post(path)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .cookie(new HttpCookie("captcha_token", token))
                .body("captcha_code=" + code);
            MockServerWebExchange exchange = MockServerWebExchange.from(request);
            AtomicBoolean authenticationReached = new AtomicBoolean();
            WebFilterChain chain = filteredExchange -> {
                authenticationReached.set(true);
                filteredExchange.getResponse().setStatusCode(HttpStatus.OK);
                return filteredExchange.getResponse().setComplete();
            };

            StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

            assertThat(authenticationReached).isTrue();
            assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.OK);
        } finally {
            codeStore.destroy();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"/login", "/registration"})
    void injectsConfiguredInputLengthOnAuthenticationPages(String path) {
        ReactiveSettingFetcher settingFetcher = mock(ReactiveSettingFetcher.class);
        CaptchaSetting setting = localSetting(6);
        when(settingFetcher.fetch(eq(CaptchaSetting.GROUP), eq(CaptchaSetting.class)))
            .thenReturn(Mono.just(setting));

        CaptchaWebFilter filter = new CaptchaWebFilter(
            settingFetcher,
            List.of(),
            mock(CaptchaCodeStore.class)
        );
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.get(path).build()
        );
        WebFilterChain chain = filteredExchange -> {
            filteredExchange.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
            byte[] html = "<html><body><form><input type=\"password\"></form></body></html>"
                .getBytes();
            return filteredExchange.getResponse().writeWith(Mono.just(
                filteredExchange.getResponse().bufferFactory().wrap(html)
            ));
        };

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        String body = exchange.getResponse().getBodyAsString().block();
        assertThat(body)
            .contains("\"localCaptchaLength\":6")
            .contains("input.maxLength=codeLength")
            .contains("input.minLength=codeLength");
    }

    @Test
    void duplicateCredentialForcesResetWithoutCountingFailureOrIssuingTicket() {
        ReactiveSettingFetcher settingFetcher = mock(ReactiveSettingFetcher.class);
        CaptchaSetting setting = localSetting(6);
        setting.setProvider("geetest");
        setting.setAllowSkip(true);
        setting.setSkipAfterFailures(3);
        when(settingFetcher.fetch(eq(CaptchaSetting.GROUP), eq(CaptchaSetting.class)))
            .thenReturn(Mono.just(setting));

        CaptchaSkipManager skipManager = new CaptchaSkipManager();
        CaptchaVerifier verifier = new CaptchaVerifier() {
            @Override
            public boolean supports(CaptchaProvider provider) {
                return provider == CaptchaProvider.GEETEST;
            }

            @Override
            public Mono<Boolean> verify(
                org.springframework.web.server.ServerWebExchange ex, CaptchaSetting s) {
                ex.getAttributes().put(CaptchaWebFilter.FORCE_RESET_KEY, Boolean.TRUE);
                ex.getAttributes().put(CaptchaWebFilter.DIAGNOSTIC_KEY,
                    GeetestVerifier.duplicateDiagnostic(13));
                return Mono.just(false);
            }
        };
        CaptchaWebFilter filter = new CaptchaWebFilter(
            settingFetcher, List.of(verifier), mock(CaptchaCodeStore.class), skipManager);
        AtomicBoolean authenticationReached = new AtomicBoolean();
        WebFilterChain chain = e -> {
            authenticationReached.set(true);
            return e.getResponse().setComplete();
        };

        MockServerWebExchange last = null;
        for (int i = 0; i < 3; i++) {
            MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/login")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body("lot_number=duplicate-lot"));
            StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();
            String location = exchange.getResponse().getHeaders().getLocation().toString();
            assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FOUND);
            assertThat(location).contains("captcha_reset=1").contains("captcha_reason=")
                .doesNotContain("captcha_skip=1");
            last = exchange;
        }
        assertThat(authenticationReached).isFalse();
        // 重复提交是可自愈的前端状态问题，不能累积到跳过阈值
        assertThat(skipManager.failures(last)).isZero();
    }

    @Test
    void loginPageIsNotCacheableAndAdvertisesPluginVersion() {
        ReactiveSettingFetcher settingFetcher = mock(ReactiveSettingFetcher.class);
        when(settingFetcher.fetch(eq(CaptchaSetting.GROUP), eq(CaptchaSetting.class)))
            .thenReturn(Mono.just(localSetting(6)));
        CaptchaWebFilter filter = new CaptchaWebFilter(
            settingFetcher, List.of(), mock(CaptchaCodeStore.class));
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.get("/login").build());
        WebFilterChain chain = e -> {
            e.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
            return e.getResponse().writeWith(Mono.just(
                e.getResponse().bufferFactory().wrap(
                    "<html><body><form><input type=\"password\"></form></body></html>"
                        .getBytes())));
        };

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertThat(exchange.getResponse().getHeaders().getFirst("Cache-Control"))
            .contains("no-store").contains("s-maxage=0");
        assertThat(exchange.getResponse().getHeaders().getFirst("CDN-Cache-Control"))
            .isEqualTo("no-store");
        String body = exchange.getResponse().getBodyAsString().block();
        assertThat(body).contains("\"pluginVersion\":\"" + CaptchaWebFilter.PLUGIN_VERSION + "\"");
        assertThat(body).contains("var SCRIPT_VERSION='" + CaptchaWebFilter.PLUGIN_VERSION + "'");
        assertThat(body).contains("window.__captchaVersion=SCRIPT_VERSION");
    }

    @Test
    void capConfigIsPublishedWithoutSecretKey() {
        ReactiveSettingFetcher settingFetcher = mock(ReactiveSettingFetcher.class);
        CaptchaSetting setting = localSetting(6);
        setting.setProvider("cap");
        setting.setCapApiEndpoint("https://cap.example.com/sitekey");
        setting.setCapSecretKey("sk-this-must-never-reach-browser");
        setting.setCapWidgetScriptUrl("https://cdn.example.com/widget.js");
        when(settingFetcher.fetch(eq(CaptchaSetting.GROUP), eq(CaptchaSetting.class)))
            .thenReturn(Mono.just(setting));
        CaptchaWebFilter filter = new CaptchaWebFilter(
            settingFetcher, List.of(), mock(CaptchaCodeStore.class));
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.get("/login").build());
        WebFilterChain chain = e -> {
            e.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
            return e.getResponse().writeWith(Mono.just(
                e.getResponse().bufferFactory().wrap(
                    "<html><body><form><input type=\"password\"></form></body></html>"
                        .getBytes())));
        };

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        String body = exchange.getResponse().getBodyAsString().block();
        assertThat(body).contains("\"provider\":\"cap\"")
            .contains("\"capApiEndpoint\":\"https://cap.example.com/sitekey/\"")
            .contains("\"capWidgetScriptUrl\":\"https://cdn.example.com/widget.js\"")
            .doesNotContain("capSecretKey")
            .doesNotContain("sk-this-must-never-reach-browser");
    }

    @Test
    void runtimeVersionEndpointIsNotCacheableAndDoesNotLeakToChain() {
        ReactiveSettingFetcher settingFetcher = mock(ReactiveSettingFetcher.class);
        CaptchaWebFilter filter = new CaptchaWebFilter(
            settingFetcher, List.of(), mock(CaptchaCodeStore.class));
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.get("/captcha_version").build());
        AtomicBoolean chainReached = new AtomicBoolean();
        WebFilterChain chain = e -> {
            chainReached.set(true);
            return e.getResponse().setComplete();
        };

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertThat(chainReached).isFalse();
        assertThat(exchange.getResponse().getBodyAsString().block())
            .isEqualTo("{\"version\":\"" + CaptchaWebFilter.PLUGIN_VERSION + "\"}");
        assertThat(exchange.getResponse().getHeaders().getFirst("Cache-Control"))
            .contains("no-store").contains("s-maxage=0");
        assertThat(exchange.getResponse().getHeaders().getFirst("CDN-Cache-Control"))
            .isEqualTo("no-store");
    }

    @Test
    void failureRedirectIsNotCacheable() {
        ReactiveSettingFetcher settingFetcher = mock(ReactiveSettingFetcher.class);
        when(settingFetcher.fetch(eq(CaptchaSetting.GROUP), eq(CaptchaSetting.class)))
            .thenReturn(Mono.just(localSetting(6)));
        CaptchaWebFilter filter = new CaptchaWebFilter(
            settingFetcher, List.of(new LocalCaptchaVerifier(mock(CaptchaCodeStore.class))),
            mock(CaptchaCodeStore.class));
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body("captcha_code=WRONG"));

        StepVerifier.create(filter.filter(exchange, e -> Mono.empty())).verifyComplete();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FOUND);
        assertThat(exchange.getResponse().getHeaders().getFirst("Cache-Control"))
            .contains("no-store").contains("s-maxage=0");
        assertThat(exchange.getResponse().getHeaders().getFirst("Pragma"))
            .isEqualTo("no-cache");
    }

    @Test
    void corptchaConfigIsPublishedWithoutSecretAndMatchesPurpose() {
        ReactiveSettingFetcher settingFetcher = mock(ReactiveSettingFetcher.class);
        CaptchaSetting setting = localSetting(6);
        setting.setProvider("corptcha");
        setting.setCorptchaSiteKey("  cpt_test_site_key  ");
        setting.setCorptchaSecret("cpt-secret-must-never-reach-browser");
        setting.setCorptchaWidgetScriptUrl("https://cdn.example.com/corptcha.iife.js");
        when(settingFetcher.fetch(eq(CaptchaSetting.GROUP), eq(CaptchaSetting.class)))
            .thenReturn(Mono.just(setting));
        CaptchaWebFilter filter = new CaptchaWebFilter(
            settingFetcher, List.of(), mock(CaptchaCodeStore.class));
        WebFilterChain chain = e -> {
            e.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
            return e.getResponse().writeWith(Mono.just(
                e.getResponse().bufferFactory().wrap(
                    "<html><body><form><input type=\"password\"></form></body></html>"
                        .getBytes())));
        };

        MockServerWebExchange login = MockServerWebExchange.from(
            MockServerHttpRequest.get("/login").build());
        StepVerifier.create(filter.filter(login, chain)).verifyComplete();
        String loginBody = login.getResponse().getBodyAsString().block();
        assertThat(loginBody)
            .contains("\"provider\":\"corptcha\"")
            .contains("\"corptchaSiteKey\":\"cpt_test_site_key\"")
            .contains("\"corptchaApiBaseUrl\":\"https://cpt-api.25y.cn\"")
            .contains("\"corptchaWidgetScriptUrl\":\"https://cdn.example.com/corptcha.iife.js\"")
            .contains("\"corptchaPurpose\":\"login\"")
            .doesNotContain("corptchaSecret")
            .doesNotContain("cpt-secret-must-never-reach-browser");

        MockServerWebExchange registration = MockServerWebExchange.from(
            MockServerHttpRequest.get("/registration").build());
        StepVerifier.create(filter.filter(registration, chain)).verifyComplete();
        assertThat(registration.getResponse().getBodyAsString().block())
            .contains("\"corptchaPurpose\":\"register\"");
    }

    @Test
    void inlineConfigCannotBreakOutOfScriptTag() {
        assertThat(CaptchaWebFilter.safeInlineJson("{\"a\":\"</script><b>&\"}"))
            .doesNotContain("</script>")
            .contains("\\" + "u003c")
            .contains("\\" + "u0026");

        ReactiveSettingFetcher settingFetcher = mock(ReactiveSettingFetcher.class);
        CaptchaSetting setting = localSetting(6);
        setting.setProvider("corptcha");
        setting.setCorptchaSiteKey("cpt_x</script><script>alert(1)</script>");
        when(settingFetcher.fetch(eq(CaptchaSetting.GROUP), eq(CaptchaSetting.class)))
            .thenReturn(Mono.just(setting));
        CaptchaWebFilter filter = new CaptchaWebFilter(
            settingFetcher, List.of(), mock(CaptchaCodeStore.class));
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.get("/login").build());
        WebFilterChain chain = e -> {
            e.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
            return e.getResponse().writeWith(Mono.just(
                e.getResponse().bufferFactory().wrap(
                    "<html><body><form></form></body></html>".getBytes())));
        };
        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();
        String body = exchange.getResponse().getBodyAsString().block();
        assertThat(body).doesNotContain("<script>alert(1)</script>");
        assertThat(body).contains("\\" + "u003c/script");
    }

    @Test
    void injectionIsInsertedOnlyOnceBeforeFinalBodyTag() {
        ReactiveSettingFetcher settingFetcher = mock(ReactiveSettingFetcher.class);
        when(settingFetcher.fetch(eq(CaptchaSetting.GROUP), eq(CaptchaSetting.class)))
            .thenReturn(Mono.just(localSetting(6)));
        CaptchaWebFilter filter = new CaptchaWebFilter(
            settingFetcher, List.of(), mock(CaptchaCodeStore.class));
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.get("/login").build());
        String html = "<html><body><div data-note=\"</body>\"></div>"
            + "<form><input type=\"password\"></form></body></html>";
        WebFilterChain chain = e -> {
            e.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
            return e.getResponse().writeWith(Mono.just(
                e.getResponse().bufferFactory().wrap(html.getBytes())));
        };
        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();
        String body = exchange.getResponse().getBodyAsString().block();
        // 注入片段本身只出现一次；脚本内部还会引用 window.__captchaConfig，不能用裸字符串计数
        assertThat(body.split("<script>window.__captchaConfig=", -1)).hasSize(2);
        assertThat(body.lastIndexOf("window.__captchaConfig"))
            .isLessThan(body.lastIndexOf("</body>"));
        assertThat(body).contains("data-note=\"</body>\"");
    }

    @Test
    void failureRedirectReturnsToOriginalAuthPageAndIsNotCacheableByCdn() {
        ReactiveSettingFetcher settingFetcher = mock(ReactiveSettingFetcher.class);
        when(settingFetcher.fetch(eq(CaptchaSetting.GROUP), eq(CaptchaSetting.class)))
            .thenReturn(Mono.just(localSetting(6)));
        CaptchaWebFilter filter = new CaptchaWebFilter(
            settingFetcher, List.of(new LocalCaptchaVerifier(mock(CaptchaCodeStore.class))),
            mock(CaptchaCodeStore.class));
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.post("/register")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body("captcha_code=WRONG"));

        StepVerifier.create(filter.filter(exchange, e -> Mono.empty())).verifyComplete();

        assertThat(exchange.getResponse().getHeaders().getLocation().toString())
            .startsWith("/register?captcha_error=1");
        assertThat(exchange.getResponse().getHeaders().getFirst("CDN-Cache-Control"))
            .isEqualTo("no-store");
    }

    private static CaptchaSetting localSetting(int length) {
        CaptchaSetting setting = new CaptchaSetting();
        setting.setEnabled(true);
        setting.setProvider("local");
        setting.setLocalCaptchaLength(length);
        return setting;
    }
}

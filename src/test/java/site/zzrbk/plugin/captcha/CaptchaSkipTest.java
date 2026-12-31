package site.zzrbk.plugin.captcha;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import run.halo.app.plugin.ReactiveSettingFetcher;

class CaptchaSkipTest {

    @Test
    void issuesSignedTicketAfterConfiguredFailures() {
        var context = context(true, 3);
        try {
            for (int attempt = 1; attempt <= 3; attempt++) {
                MockServerWebExchange exchange = postLogin(null);
                AtomicBoolean reached = new AtomicBoolean();
                StepVerifier.create(context.filter.filter(exchange, chain(reached))).verifyComplete();
                assertThat(reached).isFalse();
                assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FOUND);
                assertThat(exchange.getResponse().getCookies().getFirst("captcha_token")).isNotNull();
                if (attempt == 3) {
                    assertThat(exchange.getResponse().getHeaders().getLocation().toString())
                            .contains("captcha_error=1").contains("captcha_fails=3")
                            .contains("captcha_skip=1");
                    var ticket = exchange.getResponse().getCookies().getFirst("captcha_skip");
                    assertThat(ticket).isNotNull();
                    assertThat(ticket.getValue()).contains(".").isNotBlank();
                    assertThat(ticket.isHttpOnly()).isTrue();
                }
            }
        } finally {
            context.codeStore.destroy();
        }
    }

    @Test
    void allowsPostWhenValidTicketPresent() {
        var context = context(true, 3);
        try {
            MockServerWebExchange seed = MockServerWebExchange.from(
                    MockServerHttpRequest.get("/login").build());
            context.skipManager.issueTicket(seed, context.setting);
            String ticket = seed.getResponse().getCookies().getFirst("captcha_skip").getValue();

            MockServerWebExchange exchange = postLogin(ticket);
            AtomicBoolean reached = new AtomicBoolean();
            StepVerifier.create(context.filter.filter(exchange, chain(reached))).verifyComplete();
            assertThat(reached).isTrue();
            assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.OK);
            assertThat(exchange.getResponse().getCookies().getFirst("captcha_skip").getMaxAge().isZero())
                    .isTrue();
        } finally {
            context.codeStore.destroy();
        }
    }

    @Test
    void rejectsForgedTicketAndHonoursDisabledSwitch() {
        var context = context(false, 3);
        try {
            MockServerWebExchange forged = postLogin("9999999999999.forged.deadbeef");
            AtomicBoolean reached = new AtomicBoolean();
            StepVerifier.create(context.filter.filter(forged, chain(reached))).verifyComplete();
            assertThat(reached).isFalse();
            assertThat(forged.getResponse().getStatusCode()).isEqualTo(HttpStatus.FOUND);
        } finally {
            context.codeStore.destroy();
        }
    }

    @Test
    void failsOpenWhenSettingFetchErrors() {
        ReactiveSettingFetcher fetcher = mock(ReactiveSettingFetcher.class);
        when(fetcher.fetch(eq(CaptchaSetting.GROUP), eq(CaptchaSetting.class)))
                .thenReturn(Mono.error(new IllegalStateException("config unavailable")));
        CaptchaCodeStore store = new CaptchaCodeStore();
        try {
            CaptchaWebFilter filter = new CaptchaWebFilter(fetcher, List.of(), store);
            AtomicBoolean reached = new AtomicBoolean();
            MockServerWebExchange exchange = postLogin(null);
            StepVerifier.create(filter.filter(exchange, chain(reached))).verifyComplete();
            assertThat(reached).isTrue();
        } finally {
            store.destroy();
        }
    }

    @Test
    void validatesSkipSettings() {
        CaptchaSetting setting = new CaptchaSetting();
        assertThat(setting.isAllowSkip()).isFalse();
        assertThat(setting.getValidatedSkipAfterFailures()).isEqualTo(3);
        assertThat(setting.getValidatedSkipValidityMinutes()).isEqualTo(10);

        setting.setAllowSkip(true);
        setting.setSkipAfterFailures(0);
        setting.setSkipValidityMinutes(999);
        assertThat(setting.getValidatedSkipAfterFailures()).isEqualTo(3);
        assertThat(setting.getValidatedSkipValidityMinutes()).isEqualTo(10);

        setting.setSkipAfterFailures(5);
        setting.setSkipValidityMinutes(15);
        assertThat(setting.getValidatedSkipAfterFailures()).isEqualTo(5);
        assertThat(setting.getValidatedSkipValidityMinutes()).isEqualTo(15);
    }

    private static MockServerWebExchange postLogin(String ticket) {
        var builder = MockServerHttpRequest.post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED);
        if (ticket != null) {
            builder.cookie(new HttpCookie("captcha_skip", ticket));
        }
        return MockServerWebExchange.from(builder.body("username=admin&password=x"));
    }

    private static WebFilterChain chain(AtomicBoolean reached) {
        return exchange -> {
            reached.set(true);
            exchange.getResponse().setStatusCode(HttpStatus.OK);
            return exchange.getResponse().setComplete();
        };
    }

    private static Context context(boolean allowSkip, int threshold) {
        ReactiveSettingFetcher fetcher = mock(ReactiveSettingFetcher.class);
        CaptchaSetting setting = new CaptchaSetting();
        setting.setEnabled(true);
        setting.setProvider("local");
        setting.setAllowSkip(allowSkip);
        setting.setSkipAfterFailures(threshold);
        when(fetcher.fetch(eq(CaptchaSetting.GROUP), eq(CaptchaSetting.class)))
                .thenReturn(Mono.just(setting));
        CaptchaCodeStore store = new CaptchaCodeStore();
        CaptchaSkipManager skipManager = new CaptchaSkipManager();
        CaptchaWebFilter filter = new CaptchaWebFilter(fetcher,
                List.of(new LocalCaptchaVerifier(store)), store, skipManager);
        return new Context(filter, skipManager, store, setting);
    }

    private record Context(CaptchaWebFilter filter, CaptchaSkipManager skipManager,
                           CaptchaCodeStore codeStore, CaptchaSetting setting) {
    }
}

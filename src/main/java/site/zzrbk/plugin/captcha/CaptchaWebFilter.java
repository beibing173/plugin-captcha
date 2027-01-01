package site.zzrbk.plugin.captcha;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.http.server.reactive.ServerHttpResponseDecorator;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import run.halo.app.plugin.ReactiveSettingFetcher;
import run.halo.app.security.AdditionalWebFilter;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.Semaphore;

@Component
public class CaptchaWebFilter implements AdditionalWebFilter {

    private static final Logger log = LoggerFactory.getLogger(CaptchaWebFilter.class);
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    /** verifier 把精确失败原因写进 exchange，reject() 回显到登录页，避免必须翻服务器日志。 */
    public static final String DIAGNOSTIC_KEY = "pluginCaptcha.failureReason";

    /** 当前插件版本，随发布同步更新；下发到登录页用于识别「服务端新、前端旧」的版本错配。 */
    public static final String PLUGIN_VERSION = "1.3.1";

    /**
     * 极验凭证被重复提交时由 GeetestVerifier 置位：要求前端强制重置验证组件，
     * 且本次失败不计入连续失败次数（避免用「跳过」掩盖前端状态问题）。
     */
    public static final String FORCE_RESET_KEY = "pluginCaptcha.forceReset";

    private final ReactiveSettingFetcher settingFetcher;
    private final List<CaptchaVerifier> verifiers;
    private final CaptchaCodeStore codeStore;
    private final CaptchaSkipManager skipManager;

    // Rate limiting for captcha image: max requests per window
    private static final int MAX_IMAGE_PER_WINDOW = 60;
    private static final Duration RATE_WINDOW = Duration.ofMinutes(1);
    private final ConcurrentHashMap<String, AtomicInteger> imageRateMap = new ConcurrentHashMap<>();
    private final Semaphore imageConcurrencyLimit = new Semaphore(10);
    private Instant rateWindowStart = Instant.now();

    /** 兼容构造器，供单元测试直接使用。 */
    public CaptchaWebFilter(ReactiveSettingFetcher settingFetcher,
                            List<CaptchaVerifier> verifiers,
                            CaptchaCodeStore codeStore) {
        this(settingFetcher, verifiers, codeStore, new CaptchaSkipManager());
    }

    @Autowired
    public CaptchaWebFilter(ReactiveSettingFetcher settingFetcher,
                            List<CaptchaVerifier> verifiers,
                            CaptchaCodeStore codeStore,
                            CaptchaSkipManager skipManager) {
        this.settingFetcher = settingFetcher;
        this.verifiers = verifiers;
        this.codeStore = codeStore;
        this.skipManager = skipManager;
        log.info("PluginCaptcha filter loaded, verifiers={}", verifiers.size());
    }

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE - 10;
    }

    private static boolean isCaptchaPage(String path) {
        return "/login".equals(path) || "/registration".equals(path)
                || "/register".equals(path) || "/signup".equals(path);
    }

    private synchronized boolean checkImageRate(String clientIp) {
        if (Duration.between(rateWindowStart, Instant.now()).compareTo(RATE_WINDOW) > 0) {
            imageRateMap.clear();
            rateWindowStart = Instant.now();
        }
        AtomicInteger count = imageRateMap.computeIfAbsent(clientIp, k -> new AtomicInteger(0));
        return count.incrementAndGet() <= MAX_IMAGE_PER_WINDOW;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String path = exchange.getRequest().getURI().getPath();
        HttpMethod method = exchange.getRequest().getMethod();

        if (method == HttpMethod.POST && isCaptchaPage(path)) {
            return settingFetcher.fetch(CaptchaSetting.GROUP, CaptchaSetting.class)
                    .timeout(Duration.ofSeconds(3))
                    .defaultIfEmpty(new CaptchaSetting())
                    .flatMap(setting -> {
                        if (!Boolean.TRUE.equals(setting.getEnabled())) {
                            skipManager.clearTicket(exchange);
                            return chain.filter(exchange);
                        }
                        // 管理员开启应急放行，且持有有效签名凭证时直接放行
                        if (setting.isAllowSkip() && skipManager.hasValidTicket(exchange)) {
                            log.warn("Captcha skipped with valid emergency ticket on {}", path);
                            skipManager.clearFailures(exchange);
                            skipManager.clearTicket(exchange);
                            return chain.filter(exchange);
                        }
                        return verifyCaptcha(exchange, setting)
                                .flatMap(valid -> {
                                    if (valid) {
                                        skipManager.clearFailures(exchange);
                                        skipManager.clearTicket(exchange);
                                        return chain.filter(exchange);
                                    }
                                    if (Boolean.TRUE.equals(
                                            exchange.getAttributes().get(FORCE_RESET_KEY))) {
                                        // 重复提交是可自愈的前端状态问题，不计入连续失败、不签发跳过凭证，
                                        // 只把强制重置标记送回登录页，让用户重新完成一次验证。
                                        log.warn("Captcha duplicate geetest credential on {} - "
                                                + "force reset without counting a failure", path);
                                        return reject(exchange, path,
                                                skipManager.failures(exchange), false);
                                    }
                                    int fails = skipManager.recordFailure(exchange);
                                    boolean ticketIssued = setting.isAllowSkip()
                                            && fails >= setting.getValidatedSkipAfterFailures()
                                            && skipManager.issueTicket(exchange, setting);
                                    return reject(exchange, path, fails, ticketIssued);
                                });
                    })
                    .onErrorResume(e -> {
                        // 配置读取或验证码服务异常时不能再把管理员锁在后台外：
                        // fail-open 并留下明确日志，由管理员在后台关闭插件或排查。
                        log.error("Captcha POST error - fail-open: {}", e.getMessage());
                        return chain.filter(exchange);
                    });
        }

        if (method == HttpMethod.GET) {
            // 独立版本探针：CDN 可以缓存 /login 的 HTML，但不会缓存这个每次带随机参数的
            // 动态请求。页面里的内联脚本据此发现自己已经被缓存成旧版本并自动绕缓存重载。
            if ("/captcha_version".equals(path)) {
                return serveRuntimeVersion(exchange);
            }
            if ("/captcha_image".equals(path)) {
                return settingFetcher.fetch("basic", CaptchaSetting.class)
                        .timeout(Duration.ofSeconds(3))
                        .defaultIfEmpty(new CaptchaSetting())
                        .flatMap(setting -> {
                            if (!Boolean.TRUE.equals(setting.getEnabled())
                                    || setting.getProviderEnum() != CaptchaProvider.LOCAL) {
                                return rejectImage(exchange);
                            }
                            String ip = exchange.getRequest().getRemoteAddress() != null
                                    ? exchange.getRequest().getRemoteAddress().getAddress().getHostAddress()
                                    : "unknown";
                            if (!checkImageRate(ip)) {
                                return rejectImage(exchange);
                            }
                            if (!imageConcurrencyLimit.tryAcquire()) {
                                return rejectImage(exchange);
                            }
                            return serveCaptchaImage(exchange, setting)
                                    .doFinally(s -> imageConcurrencyLimit.release());
                        })
                        .onErrorResume(e -> {
                            log.error("Captcha image error: {}", e.getMessage());
                            return rejectImage(exchange);
                        });
            }

            if (isCaptchaPage(path)) {
                return settingFetcher.fetch("basic", CaptchaSetting.class)
                        .timeout(Duration.ofSeconds(3))
                        .defaultIfEmpty(new CaptchaSetting())
                        .flatMap(setting -> {
                            if (!Boolean.TRUE.equals(setting.getEnabled())) {
                                return chain.filter(exchange);
                            }
                            return injectCaptcha(exchange, chain, setting);
                        })
                        .onErrorResume(e -> {
                            log.error("Captcha GET error - serving page without captcha: {}",
                                    e.getMessage());
                            return chain.filter(exchange);
                        });
            }
        }

        return chain.filter(exchange);
    }

    private Mono<Void> serveCaptchaImage(ServerWebExchange exchange, CaptchaSetting setting) {
        int length = setting.getValidatedLocalCaptchaLength();
        int width = setting.getLocalCaptchaWidth() != null ? setting.getLocalCaptchaWidth() : 130;
        int height = setting.getLocalCaptchaHeight() != null ? setting.getLocalCaptchaHeight() : 48;

        if (width < 40 || width > 600) width = 130;
        if (height < 20 || height > 300) height = 48;

        String code = codeStore.generateCode(length);
        String token = CaptchaCodeStore.generateToken();
        if (!codeStore.store(token, code)) {
            return rejectImage(exchange);
        }

        byte[] imageBytes = codeStore.generateImage(code, width, height);

        ServerHttpResponse response = exchange.getResponse();
        response.getHeaders().setContentType(MediaType.IMAGE_PNG);
        // 图片响应同时下发一次性 captcha_token Cookie，被 CDN 缓存会造成多人共用同一 token
        response.getHeaders().set("Cache-Control",
                "no-store, no-cache, must-revalidate, max-age=0, s-maxage=0");
        response.getHeaders().set("CDN-Cache-Control", "no-store");
        response.getHeaders().set("Pragma", "no-cache");
        response.getHeaders().set("Expires", "0");

        response.addCookie(org.springframework.http.ResponseCookie.from("captcha_token", token)
                .path("/")
                .httpOnly(true)
                .sameSite("Lax")
                .maxAge(Duration.ofMinutes(5))
                .build());

        return response.writeWith(Mono.just(response.bufferFactory().wrap(imageBytes)));
    }

    /** 版本探针响应：只回显插件版本，绝不兜底放行任何登录请求。 */
    private Mono<Void> serveRuntimeVersion(ServerWebExchange exchange) {
        ServerHttpResponse response = exchange.getResponse();
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().set("Cache-Control",
                "no-store, no-cache, must-revalidate, max-age=0, s-maxage=0");
        response.getHeaders().set("CDN-Cache-Control", "no-store");
        response.getHeaders().set("Pragma", "no-cache");
        byte[] body = ("{\"version\":\"" + PLUGIN_VERSION + "\"}")
                .getBytes(StandardCharsets.UTF_8);
        response.getHeaders().setContentLength(body.length);
        return response.writeWith(Mono.just(response.bufferFactory().wrap(body)));
    }

    private Mono<Void> rejectImage(ServerWebExchange exchange) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(HttpStatus.TOO_MANY_REQUESTS);
        return response.setComplete();
    }

    private Mono<Void> injectCaptcha(ServerWebExchange exchange, WebFilterChain chain,
                                     CaptchaSetting setting) {
        String configJson = buildConfigJson(exchange, setting);
        String captchaJsInline = getCaptchaJs();
        String injection = "<script>window.__captchaConfig=" + configJson
                + ";</script><script>" + captchaJsInline + "</script>";

        ServerHttpResponse originalResponse = exchange.getResponse();
        // 登录/注册页 HTML 内联着 captcha.js 全文，是动态内容，绝不能被 CDN 缓存。
        // 否则源站升级后 CDN 仍发放旧脚本，形成「服务端新、前端旧」的版本错配：
        // 服务端已强制重置，前端却仍提交旧凭证。
        // s-maxage=0 / max-age=0 / CDN-Cache-Control 覆盖「只认共享缓存过期时间」或
        // 「忽略源站 Cache-Control」等 CDN 配置；前端另有版本错配自动绕缓存兜底。
        originalResponse.getHeaders().set("Cache-Control",
                "no-store, no-cache, must-revalidate, max-age=0, s-maxage=0");
        originalResponse.getHeaders().set("CDN-Cache-Control", "no-store");
        originalResponse.getHeaders().set("Pragma", "no-cache");
        originalResponse.getHeaders().set("Expires", "0");
        ServerHttpResponse decoratedResponse =
                new ServerHttpResponseDecorator(originalResponse) {
            @Override
            public Mono<Void> writeWith(Publisher<? extends DataBuffer> body) {
                return DataBufferUtils.join(body).flatMap(dataBuffer -> {
                    byte[] bytes = new byte[dataBuffer.readableByteCount()];
                    dataBuffer.read(bytes);
                    DataBufferUtils.release(dataBuffer);

                    byte[] resultBytes;
                    try {
                        MediaType ct = getHeaders().getContentType();
                        boolean isHtml = ct != null
                                && ct.toString().toLowerCase().contains("text/html");

                        if (isHtml) {
                            String html = new String(bytes, StandardCharsets.UTF_8);
                            html = cleanPreviousInjections(html);
                            html = insertBeforeBody(html, injection);
                            resultBytes = html.getBytes(StandardCharsets.UTF_8);
                            getDelegate().getHeaders()
                                    .setContentLength(resultBytes.length);
                        } else {
                            resultBytes = bytes;
                        }
                    } catch (Exception e) {
                        log.error("Captcha inject error: {}", e.getMessage());
                        getDelegate().getHeaders().setContentLength(bytes.length);
                        resultBytes = bytes;
                    }

                    return getDelegate().writeWith(Mono.just(
                            getDelegate().bufferFactory().wrap(resultBytes)));
                });
            }

            @Override
            public Mono<Void> writeAndFlushWith(
                    Publisher<? extends Publisher<? extends DataBuffer>> body) {
                return writeWith(Flux.from(body).flatMapSequential(p -> p));
            }
        };

        return chain.filter(exchange.mutate().response(decoratedResponse).build());
    }

    private static String cleanPreviousInjections(String html) {
        html = html.replaceAll(
                "<script>window\\.__captchaConfig[^<]*</script>", "");
        html = html.replaceAll(
                "<script>[\\s\\S]*?\\[Captcha\\][\\s\\S]*?</script>", "");
        return html;
    }

    private static String insertBeforeBody(String html, String injection) {
        // 用 lastIndexOf 只替换真正的收尾标签；String.replace 会替换正文里所有同名字符串，
        // 在多处出现 </body> 文本时会把脚本注入到错误位置甚至注入多次。
        int idx = html.lastIndexOf("</body>");
        if (idx >= 0) {
            return html.substring(0, idx) + injection + "\n" + html.substring(idx);
        }
        return html + injection;
    }

    private Mono<Boolean> verifyCaptcha(ServerWebExchange exchange, CaptchaSetting setting) {
        CaptchaProvider provider = setting.getProviderEnum();
        return verifiers.stream()
                .filter(v -> v.supports(provider))
                .findFirst()
                .map(v -> v.verify(exchange, setting))
                .orElse(Mono.just(false));
    }

    private String buildConfigJson(ServerWebExchange exchange, CaptchaSetting setting) {
        try {
            Map<String, Object> config = new LinkedHashMap<>();
            config.put("pluginVersion", PLUGIN_VERSION);
            config.put("provider", setting.getProviderEnum().name().toLowerCase());
            config.put("enabled", setting.getEnabled());
            config.put("geetestId", setting.getGeetestId());
            config.put("cloudflareSiteKey", setting.getCloudflareSiteKey());
            // Cap 只下发公开的端点与 widget 脚本地址，Secret Key 永远留在服务端
            config.put("capApiEndpoint", setting.getValidatedCapApiEndpoint());
            config.put("capWidgetScriptUrl", setting.getValidatedCapWidgetScriptUrl(
                    CapVerifier.DEFAULT_WIDGET_SCRIPT));
            // Corptcha 只下发公开的 Site ID、服务地址、SDK 地址与场景标识；Secret 永远留在服务端
            config.put("corptchaSiteKey", setting.getTrimmedCorptchaSiteKey());
            config.put("corptchaApiBaseUrl",
                    setting.getValidatedCorptchaApiBaseUrl(CorptchaVerifier.DEFAULT_API_BASE));
            config.put("corptchaWidgetScriptUrl",
                    setting.getValidatedCorptchaWidgetScriptUrl(
                            CorptchaVerifier.DEFAULT_WIDGET_SCRIPT));
            // 与服务端 verify 使用同一份路径映射，避免 TOKEN_PURPOSE_MISMATCH
            config.put("corptchaPurpose",
                    CorptchaVerifier.purposeFor(exchange.getRequest().getURI().getPath()));
            config.put("captchaImageUrl", "/captcha_image");
            config.put("localCaptchaLength", setting.getValidatedLocalCaptchaLength());
            config.put("allowSkip", setting.isAllowSkip());
            config.put("skipAfterFailures", setting.getValidatedSkipAfterFailures());
            config.put("skipEligible", setting.isAllowSkip()
                    && skipManager.hasValidTicket(exchange));
            return safeInlineJson(OBJECT_MAPPER.writeValueAsString(config));
        } catch (JsonProcessingException e) {
            return "{}";
        }
    }

    /**
     * 配置会被直接拼进 HTML 的 {@code <script>} 内联块。管理员在密钥框里误粘的
     * {@code </script>}、HTML 片段若不做转义，会提前闭合脚本标签并注入任意脚本。
     * 按 JSON 标准转义成 Unicode 转义序列，浏览器解析后仍是原始字符串，不影响任何配置值。
     */
    static String safeInlineJson(String json) {
        // 注意：源码（含注释）里不能直接写反斜杠加 u 开头的序列，javac 会在词法阶段
        // 把它当成 Unicode 转义处理，因此用拼接方式生成反斜杠前缀。
        String u = "\\" + "u";
        return json.replace("<", u + "003c")
                .replace(">", u + "003e")
                .replace("&", u + "0026")
                .replace(String.valueOf((char) 0x2028), u + "2028")
                .replace(String.valueOf((char) 0x2029), u + "2029");
    }

    private String getCaptchaJs() {
        try {
            var is = getClass().getClassLoader()
                    .getResourceAsStream("console/captcha.js");
            if (is != null) {
                String loaded = new String(is.readAllBytes(), StandardCharsets.UTF_8);
                if (loaded.length() > 50) {
                    log.info("Loaded captcha.js from classpath ({} chars)", loaded.length());
                    return loaded;
                }
                log.warn("captcha.js too short: {} chars", loaded.length());
            } else {
                log.error("captcha.js NOT FOUND in classpath!");
            }
        } catch (Exception e) {
            log.error("Failed to load captcha.js: {}", e.getMessage());
        }
        return "console.error('[Captcha] captcha.js failed to load');";
    }

    private Mono<Void> reject(ServerWebExchange exchange, String pagePath,
                             int fails, boolean ticketIssued) {
        ServerHttpResponse response = exchange.getResponse();
        // 本地验证码 token 是一次性的：验证失败时已被消费，必须清掉 Cookie，
        // 让前端重新请求 /captcha_image 领取新 token。否则用户拿旧 token 反复提交会一直失败。
        skipManager.clearConsumedToken(exchange);
        // 回到用户实际提交时所在的页面；此前 /register、/signup 失败会错误地跳到 /login
        String target = !"/login".equals(pagePath) && isCaptchaPage(pagePath)
                ? pagePath : "/login";
        String location = target + "?captcha_error=1&captcha_fails=" + fails;
        if (ticketIssued) {
            location += "&captcha_skip=1";
        }
        if (Boolean.TRUE.equals(exchange.getAttributes().get(FORCE_RESET_KEY))) {
            location += "&captcha_reset=1";
        }
        Object reason = exchange.getAttributes().get(DIAGNOSTIC_KEY);
        if (reason instanceof String text && !text.isBlank()) {
            if (text.length() > 180) {
                text = text.substring(0, 180) + "...";
            }
            location += "&captcha_reason=" + URLEncoder.encode(text, StandardCharsets.UTF_8);
        }
        // 302 也不能被 CDN 缓存：URL 里带着本次失败的排障参数，
        // 一旦被缓存，后续访客会看到别人的错误提示，甚至拿到错配的重定向。
        response.getHeaders().set("Cache-Control",
                "no-store, no-cache, must-revalidate, max-age=0, s-maxage=0");
        response.getHeaders().set("CDN-Cache-Control", "no-store");
        response.getHeaders().set("Pragma", "no-cache");
        response.setStatusCode(HttpStatus.FOUND);
        response.getHeaders().setLocation(URI.create(location));
        return response.setComplete();
    }
}

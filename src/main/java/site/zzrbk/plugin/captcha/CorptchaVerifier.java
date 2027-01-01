package site.zzrbk.plugin.captcha;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Corptcha（corptcha.com）验证器。
 *
 * 官方链路：前端 SDK 渲染组件，用户通过后 onSuccess 返回一次性 token；
 * 服务端把 {@code token / purpose / siteKey} 以 JSON POST 到
 * {@code <apiBaseUrl>/v1/verify}，请求头带 {@code Authorization: Bearer <Secret>}。
 * 只有 HTTP 2xx 且响应体 {@code success === true} 才算通过，绝不信任前端传来的布尔值。
 * 文档写的是成功返回 200，但线上部分场景返回 201 Created（官方 Node / Java 示例也用
 * {@code response.ok} / {@code isSuccessful()} 判定 2xx），因此不能写死 200。
 *
 * 与极验 / Cap 一样，令牌是一次性的：重复提交只会被服务端拒绝，所以沿用
 * 「只存令牌指纹、重复提交强制前端重置、不计入连续失败次数」的成熟策略。
 */
@Component
public class CorptchaVerifier implements CaptchaVerifier {

    private static final Logger log = LoggerFactory.getLogger(CorptchaVerifier.class);

    public static final String TOKEN_PARAM = "corptcha-token";
    public static final String DEFAULT_API_BASE = "https://cpt-api.25y.cn";
    /** 官方 SDK 托管在国内静态资源 CDN，文件名固定，升级无需改动接入代码。 */
    public static final String DEFAULT_WIDGET_SCRIPT =
            "https://res.25y.cn/corptcha/corptcha.iife.js";

    private static final Map<String, Long> SEEN_TOKENS = new ConcurrentHashMap<>();
    private static final long TOKEN_TTL_MS = Duration.ofMinutes(10).toMillis();
    private static final long CLEANUP_INTERVAL_MS = Duration.ofHours(1).toMillis();
    private static final AtomicLong LAST_CLEANUP = new AtomicLong(System.currentTimeMillis());

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Override
    public boolean supports(CaptchaProvider provider) {
        return provider == CaptchaProvider.CORPTCHA;
    }

    @Override
    public Mono<Boolean> verify(ServerWebExchange exchange, CaptchaSetting setting) {
        return exchange.getFormData().flatMap(formData -> {
            String token = formData.getFirst(TOKEN_PARAM);
            if (token == null || token.isBlank()) {
                log.warn("Corptcha: missing {} field, received field names={}",
                        TOKEN_PARAM, formData.keySet());
                diagnostic(exchange, "登录请求中没有 Corptcha 令牌（" + TOKEN_PARAM
                        + " 隐藏字段未提交，或提交到了别的表单）；服务端实际收到："
                        + abbreviate(formData.keySet().toString(), 120));
                return Mono.just(false);
            }

            String siteKey = setting.getTrimmedCorptchaSiteKey();
            String secret = setting.getCorptchaSecret() == null
                    ? "" : setting.getCorptchaSecret().trim();
            if (siteKey.isEmpty() || secret.isEmpty()) {
                log.error("Corptcha: siteKey or secret not configured (siteKey set={}, secret set={})",
                        !siteKey.isEmpty(), !secret.isEmpty());
                diagnostic(exchange, "Corptcha 的 Site ID 或 Secret 未配置：请在控制台"
                        + "「站点管理」创建站点并复制 Site ID（cpt_ 开头）与 Secret，"
                        + "两者都填进插件设置（Secret 只在后端使用）");
                return Mono.just(false);
            }

            long now = System.currentTimeMillis();
            cleanup(now);
            String fingerprint = fingerprint(token);
            Long firstSeen = SEEN_TOKENS.putIfAbsent(fingerprint, now);
            if (firstSeen != null) {
                long ageSec = (now - firstSeen) / 1000;
                if (now - firstSeen > TOKEN_TTL_MS) {
                    SEEN_TOKENS.put(fingerprint, now);
                    diagnostic(exchange, staleTokenDiagnostic(ageSec));
                    log.warn("Corptcha: stale token resubmitted ({}s ago) - force reset", ageSec);
                } else {
                    diagnostic(exchange, duplicateTokenDiagnostic(ageSec));
                    log.warn("Corptcha: duplicate token submitted (first seen {}s ago)"
                            + " - force reset", ageSec);
                }
                exchange.getAttributes().put(CaptchaWebFilter.FORCE_RESET_KEY, Boolean.TRUE);
                return Mono.just(false);
            }

            String apiBase = setting.getValidatedCorptchaApiBaseUrl(DEFAULT_API_BASE);
            String purpose = purposeFor(exchange.getRequest().getURI().getPath());
            Map<String, String> payload = new LinkedHashMap<>();
            payload.put("token", token);
            payload.put("purpose", purpose);
            payload.put("siteKey", siteKey);
            log.info("Corptcha fingerprint: token_len={}, purpose={}, apiBase_len={}",
                    token.length(), purpose, apiBase.length());

            return WebClient.create()
                    .post()
                    .uri(apiBase + "/v1/verify")
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + secret)
                    .contentType(MediaType.APPLICATION_JSON)
                    .bodyValue(payload)
                    .exchangeToMono(response -> response.bodyToMono(String.class)
                            .defaultIfEmpty("")
                            .map(body -> evaluate(exchange,
                                    response.statusCode().value(), body)))
                    .timeout(Duration.ofSeconds(10))
                    .onErrorResume(e -> {
                        log.error("Corptcha verify error: {}", e.toString());
                        diagnostic(exchange, "无法连通 Corptcha 验证服务（网络/超时）："
                                + e.getClass().getSimpleName() + ": "
                                + abbreviate(e.getMessage(), 100)
                                + "；这个请求由 Halo 服务器发出，浏览器开代理没有作用，"
                                + "请确认服务器能访问 " + DEFAULT_API_BASE);
                        return Mono.just(false);
                    });
        }).switchIfEmpty(Mono.fromSupplier(() -> {
            diagnostic(exchange, "登录表单数据为空，插件无法读取 Corptcha 令牌");
            return false;
        }));
    }

    /**
     * 一律按 2xx 判定成功状态码：文档写 200，线上实测 201 Created，
     * 官方 Node/Java 示例也用 response.ok / isSuccessful()。全部兼容，别写死某一个值。
     */
    static boolean isSuccessStatus(int status) {
        return status >= 200 && status < 300;
    }

    /** 2xx 且 success 严格为布尔 true 才放行，绝不信任前端传来的布尔值。 */
    boolean evaluate(ServerWebExchange exchange, int status, String body) {
        boolean ok = isSuccessStatus(status) && parseResponse(body);
        log.info("Corptcha verify result: status={}, success={}", status, ok);
        if (ok) {
            return true;
        }
        if (requiresReset(body)) {
            exchange.getAttributes().put(CaptchaWebFilter.FORCE_RESET_KEY, Boolean.TRUE);
        }
        diagnostic(exchange, diagnose(status, body));
        return false;
    }

    Boolean parseResponse(String body) {
        try {
            JsonNode node = objectMapper.readTree(body);
            String errorCode = node.path("errorCode").asText("");
            boolean success = node.path("success").isBoolean()
                    && node.path("success").asBoolean(false)
                    && errorCode.isEmpty();
            if (!success) {
                log.warn("Corptcha secondary validation failed: errorCode={}", errorCode);
            }
            return success;
        } catch (Exception e) {
            log.error("Corptcha response parse error", e);
            return false;
        }
    }

    /** 把官方 errorCode 翻译成管理员能直接照做的一句话，不含任何令牌或 Secret。 */
    static String diagnose(int status, String body) {
        String code;
        String message;
        try {
            JsonNode node = new ObjectMapper().readTree(body);
            code = node.path("errorCode").asText("");
            message = node.path("message").asText("");
        } catch (Exception e) {
            code = "";
            message = "";
        }
        if (code.isEmpty() && isSuccessStatus(status)) {
            return "Corptcha 响应（HTTP " + status + "）缺少 success=true"
                    + "（检查控制台站点配置与 Secret 是否正确，或服务端返回格式有变化）";
        }
        String prefix = "Corptcha 二次校验未通过（HTTP " + status + "，"
                + (code.isEmpty() ? "UNKNOWN" : code) + "）";
        switch (code) {
            case "UNAUTHORIZED":
                return prefix + "：Secret 错误或没带 Bearer 头。请到控制台"
                        + "「站点管理 → 站点配置 → 密钥」重新复制 Secret，"
                        + "注意不是控制台登录密码，也不是 Site ID";
            case "TOKEN_NOT_FOUND":
                return prefix + "：令牌无效或已被使用过（重复提交）。"
                        + "请刷新登录页重新完成一次验证再登录，插件已强制重置验证";
            case "TOKEN_EXPIRED":
                return prefix + "：令牌已过期，请刷新登录页并尽快完成验证后提交";
            case "TOKEN_SITE_MISMATCH":
                return prefix + "：令牌与站点不匹配，检查插件里的 Site ID 是否与"
                        + "控制台创建站点时复制的一致";
            case "TOKEN_PURPOSE_MISMATCH":
                return prefix + "：场景标识与签发时不一致（登录用 login，注册用 register），"
                        + "插件会自动匹配，若持续出现请刷新登录页重试";
            case "REQUEST_VALIDATION_FAILED":
                return prefix + "：请求体格式错误，通常是 Site ID 填错或未以 cpt_ 开头";
            case "SITE_DISABLED":
                return prefix + "：站点在 Corptcha 控制台被停用，请到「站点管理」重新启用";
            case "QUOTA_EXCEEDED":
                return prefix + "：本月验证额度已用完，请到控制台「套餐管理」升级或等待下月重置";
            default:
                return prefix + (message.isEmpty() ? "" : "：" + abbreviate(message, 80))
                        + "。可在 https://cpt-api.25y.cn/debug 查看调试信息";
        }
    }

    /** 令牌已被消费或过期时，前端必须弃用旧令牌，否则下一次提交还会带旧值。 */
    static boolean requiresReset(String body) {
        try {
            String code = new ObjectMapper().readTree(body).path("errorCode").asText("");
            return "TOKEN_NOT_FOUND".equals(code) || "TOKEN_EXPIRED".equals(code);
        } catch (Exception e) {
            return false;
        }
    }

    /** 前后端共用同一份路径映射，杜绝 TOKEN_PURPOSE_MISMATCH。 */
    static String purposeFor(String path) {
        if ("/registration".equals(path) || "/register".equals(path)
                || "/signup".equals(path)) {
            return "register";
        }
        return "login";
    }

    static String duplicateTokenDiagnostic(long ageSec) {
        return "同一份 Corptcha 令牌被重复提交（距上次 " + ageSec
                + " 秒）；令牌一次性，重复提交必然失败。常见于登录失败后未重新验证就再次点击登录，"
                + "或浏览器恢复了旧表单值。插件已强制重置验证，请重新完成人机验证后再登录";
    }

    static String staleTokenDiagnostic(long ageSec) {
        return "Corptcha 令牌是 " + ageSec + " 秒前（约 " + (ageSec / 60)
                + " 分钟前）已提交过的旧令牌；登录页长时间未刷新导致旧凭证被再次提交。"
                + "插件已强制重置验证，请刷新登录页后重新完成人机验证再登录";
    }

    private static void cleanup(long now) {
        long last = LAST_CLEANUP.get();
        if (now - last > CLEANUP_INTERVAL_MS && LAST_CLEANUP.compareAndSet(last, now)) {
            SEEN_TOKENS.entrySet().removeIf(e -> now - e.getValue() > TOKEN_TTL_MS);
        }
        if (SEEN_TOKENS.size() > 2000) {
            SEEN_TOKENS.entrySet().removeIf(e -> now - e.getValue() > TOKEN_TTL_MS);
        }
    }

    private static void diagnostic(ServerWebExchange exchange, String message) {
        exchange.getAttributes().put(CaptchaWebFilter.DIAGNOSTIC_KEY, message);
    }

    /** 只保存 SHA-256 前 16 字节的指纹，绝不保存令牌明文。 */
    static String fingerprint(String token) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest(token.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 16; i++) {
                sb.append(String.format("%02x", hash[i]));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException("SHA-256 failed", e);
        }
    }

    private static String abbreviate(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() <= max ? value : value.substring(0, max) + "...";
    }
}

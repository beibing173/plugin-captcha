package site.zzrbk.plugin.captcha;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;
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
 * Cap（trycap.dev / capd）验证器。
 *
 * 官方链路：前端 cap-widget 求解工作量证明后把一次性令牌放在 cap-token 字段提交，
 * 服务端把 secret 与 response 以 JSON POST 到 {@code <endpoint>siteverify}，
 * 有效令牌返回 {@code {"success": true}}。端点形如 {@code https://cap.example.com/<site-key>/}。
 *
 * 令牌与极验 pass_token 一样是一次性的，因此沿用「重复提交强制重置、不计失败次数」的策略，
 * 避免把「登录失败后旧凭证残留」误算成连续失败而触发应急放行。
 */
@Component
public class CapVerifier implements CaptchaVerifier {

    private static final Logger log = LoggerFactory.getLogger(CapVerifier.class);
    public static final String TOKEN_PARAM = "cap-token";
    /** capd 官方 CDN 上的 widget 脚本；国内访问不稳时可在插件设置里改成自托管地址。 */
    public static final String DEFAULT_WIDGET_SCRIPT =
            "https://cdn.jsdelivr.net/npm/cap-widget@0.1.71";

    /** 只保存令牌指纹（SHA-256 前 32 位），绝不保存令牌明文。 */
    private static final Map<String, Long> SEEN_TOKENS = new ConcurrentHashMap<>();
    private static final long TOKEN_TTL_MS = Duration.ofMinutes(10).toMillis();
    private static final long CLEANUP_INTERVAL_MS = Duration.ofHours(1).toMillis();
    private static final AtomicLong LAST_CLEANUP = new AtomicLong(System.currentTimeMillis());

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Override
    public boolean supports(CaptchaProvider provider) {
        return provider == CaptchaProvider.CAP;
    }

    @Override
    public Mono<Boolean> verify(ServerWebExchange exchange, CaptchaSetting setting) {
        return exchange.getFormData().flatMap(formData -> {
            String token = formData.getFirst(TOKEN_PARAM);
            if (token == null || token.isBlank()) {
                log.warn("Cap: missing cap-token field, received field names={}",
                        formData.keySet());
                diagnostic(exchange, "登录请求中没有 Cap 令牌（cap-token 隐藏字段未提交，"
                        + "或提交到了别的表单）；服务端实际收到："
                        + abbreviate(formData.keySet().toString(), 120));
                return Mono.just(false);
            }

            String endpoint = setting.getValidatedCapApiEndpoint();
            String secret = setting.getCapSecretKey() == null
                    ? "" : setting.getCapSecretKey().trim();
            if (endpoint.isEmpty() || secret.isEmpty()) {
                log.error("Cap: endpoint or secret not configured (endpoint set={}, secret set={})",
                        !endpoint.isEmpty(), !secret.isEmpty());
                diagnostic(exchange, "Cap 服务端地址或 Secret Key 未配置"
                        + "（请在插件设置里检查；Secret Key 不是控制台的 ADMIN_KEY）");
                return Mono.just(false);
            }

            long now = System.currentTimeMillis();
            cleanup(now);
            String fingerprint = fingerprint(token);
            Long firstSeen = SEEN_TOKENS.putIfAbsent(fingerprint, now);
            if (firstSeen != null) {
                long ageSec = (now - firstSeen) / 1000;
                if (now - firstSeen > TOKEN_TTL_MS) {
                    log.warn("Cap: stale token resubmitted ({}s ago) - force reset", ageSec);
                    SEEN_TOKENS.put(fingerprint, now);
                    diagnostic(exchange, staleTokenDiagnostic(ageSec));
                } else {
                    log.warn("Cap: duplicate token submitted (first seen {}s ago) - force reset",
                            ageSec);
                    diagnostic(exchange, duplicateTokenDiagnostic(ageSec));
                }
                exchange.getAttributes().put(CaptchaWebFilter.FORCE_RESET_KEY, Boolean.TRUE);
                return Mono.just(false);
            }

            log.info("Cap fingerprint: token_len={}, endpoint_len={}", token.length(),
                    endpoint.length());

            Map<String, String> payload = new LinkedHashMap<>();
            payload.put("secret", secret);
            payload.put("response", token);

            return WebClient.create()
                    .post()
                    .uri(endpoint + "siteverify")
                    .contentType(MediaType.APPLICATION_JSON)
                    .bodyValue(payload)
                    .retrieve()
                    .bodyToMono(String.class)
                    .timeout(Duration.ofSeconds(10))
                    .map(body -> {
                        boolean ok = parseResponse(body);
                        if (!ok) {
                            // 令牌被消费/过期时必须让前端重置，否则下一次提交还会带旧令牌
                            if (requiresReset(body)) {
                                exchange.getAttributes().put(
                                        CaptchaWebFilter.FORCE_RESET_KEY, Boolean.TRUE);
                            }
                            diagnostic(exchange, diagnose(body));
                        }
                        return ok;
                    })
                    .onErrorResume(e -> {
                        log.error("Cap siteverify error: {}", e.toString());
                        if (e instanceof WebClientResponseException wre) {
                            diagnostic(exchange, "Cap 服务端返回 HTTP "
                                    + wre.getStatusCode().value() + "；常见原因：Secret Key 不对、"
                                    + "站点密钥路径填错、或 Cap 实例版本过旧（旧版哈希密钥会返回 403）。"
                                    + "注意浏览器开代理不影响 Halo 服务器发出的这个请求");
                        } else {
                            diagnostic(exchange, "无法连通 Cap 服务端（网络/超时）："
                                    + e.getClass().getSimpleName() + ": "
                                    + abbreviate(e.getMessage(), 100)
                                    + "；请确认 Halo 服务器能访问所填的 Cap 服务端地址");
                        }
                        return Mono.just(false);
                    });
        }).switchIfEmpty(Mono.fromSupplier(() -> {
            diagnostic(exchange, "登录表单数据为空，插件无法读取 Cap 令牌");
            return false;
        }));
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

    /** 重复提交时给管理员看的诊断文案，独立出来便于回归测试。 */
    static String duplicateTokenDiagnostic(long ageSec) {
        return "同一份 Cap 令牌被重复提交（距上次 " + ageSec
                + " 秒）；Cap 令牌一次性，重复提交必然失败。常见于登录失败后未重新验证就再次点击登录，"
                + "或浏览器恢复了旧表单值。插件已强制重置验证，请重新完成人机验证后再登录";
    }

    static String staleTokenDiagnostic(long ageSec) {
        return "Cap 令牌是 " + ageSec + " 秒前（约 " + (ageSec / 60)
                + " 分钟前）已提交过的旧令牌；登录页长时间未刷新导致旧凭证被再次提交。"
                + "插件已强制重置验证，请刷新登录页后重新完成人机验证再登录";
    }

    /** capd 判定令牌已被消费/过期时同样下发强制重置。 */
    static boolean requiresReset(String body) {
        try {
            String error = new ObjectMapper().readTree(body).path("error")
                    .asText("").toLowerCase();
            return error.contains("used") || error.contains("expire")
                    || error.contains("invalid token") || error.contains("already");
        } catch (Exception e) {
            return false;
        }
    }

    /** 官方规范：只有 success 为 true 才算通过；日志只记录结果与 error，不记录令牌。 */
    Boolean parseResponse(String body) {
        try {
            JsonNode node = objectMapper.readTree(body);
            boolean success = node.path("success").asBoolean(false);
            if (!success) {
                log.warn("Cap secondary validation failed: error={}",
                        node.path("error").asText(""));
            }
            return success;
        } catch (Exception e) {
            log.error("Cap response parse error", e);
            return false;
        }
    }

    /** 把 capd 的 error 字段翻译成管理员能看懂的一句话，不含任何令牌。 */
    static String diagnose(String body) {
        try {
            JsonNode node = new ObjectMapper().readTree(body);
            if (node.path("success").asBoolean(false)) {
                return "Cap 响应结构异常：success=true 却未被判为通过";
            }
            String error = node.path("error").asText("");
            String lower = error.toLowerCase();
            if (lower.contains("secret")) {
                return "Cap 返回 " + error + "：Secret Key 不对或与端点里的站点密钥不匹配，"
                        + "请到 Cap 控制台「Key settings → Add Cap to your site」重新复制 Secret Key"
                        + "（注意不是 ADMIN_KEY）";
            }
            if (lower.contains("expire") || lower.contains("timeout")) {
                return "Cap 返回 " + error + "：令牌已过期，请刷新登录页后尽快完成验证并提交";
            }
            if (lower.contains("used") || lower.contains("already")) {
                return "Cap 返回 " + error + "：令牌已被使用过（重复提交）。"
                        + "请刷新登录页重新完成验证，不要连续点击登录按钮";
            }
            if (error.isEmpty()) {
                return "Cap 二次校验未通过，响应中没有给出原因（检查端点是否指向正确的站点密钥）";
            }
            return "Cap 二次校验未通过：" + error;
        } catch (Exception e) {
            return "Cap 响应不是有效 JSON（检查服务地址是否填成了控制台页面而不是站点密钥端点）";
        }
    }

    private static void diagnostic(ServerWebExchange exchange, String message) {
        exchange.getAttributes().put(CaptchaWebFilter.DIAGNOSTIC_KEY, message);
    }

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

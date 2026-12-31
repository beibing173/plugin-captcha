package site.zzrbk.plugin.captcha;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseCookie;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;

/**
 * 连续验证失败的应急放行管理。
 *
 * <p>只有管理员在插件设置里打开 {@code allowSkip} 才会启用。失败次数按客户端
 * （IP + User-Agent 哈希）统计在服务端内存中，达到阈值后签发一个带 HMAC 签名、
 * 绑定客户端、有有效期的 HttpOnly Cookie。凭证不会被前端伪造，也不能跨客户端使用。
 * 凭证在有效期内可重复使用，验证成功后立即清除，避免「失败一次就永远被锁住」。
 */
@Component
public class CaptchaSkipManager {

    private static final Logger log = LoggerFactory.getLogger(CaptchaSkipManager.class);

    public static final String TICKET_COOKIE = "captcha_skip";
    private static final String TOKEN_COOKIE = "captcha_token";
    private static final Duration FAILURE_WINDOW = Duration.ofMinutes(30);
    private static final int MAX_TRACKED_CLIENTS = 10000;

    private final byte[] secret = new byte[32];
    private final Map<String, FailureRecord> failures = new ConcurrentHashMap<>();

    public CaptchaSkipManager() {
        new SecureRandom().nextBytes(secret);
    }

    /** 客户端标识：IP + User-Agent 的哈希，避免把 IP 明文放进 Cookie。 */
    public String clientId(ServerWebExchange exchange) {
        String ip = exchange.getRequest().getRemoteAddress() != null
                ? exchange.getRequest().getRemoteAddress().getAddress().getHostAddress()
                : "unknown";
        String ua = exchange.getRequest().getHeaders().getFirst("User-Agent");
        return sha256Hex(ip + "|" + (ua == null ? "" : ua)).substring(0, 32);
    }

    /** 记录一次失败，返回该客户端在当前窗口内的连续失败次数。 */
    public int recordFailure(ServerWebExchange exchange) {
        if (failures.size() > MAX_TRACKED_CLIENTS) {
            long now = System.currentTimeMillis();
            failures.entrySet().removeIf(e -> now - e.getValue().lastFailure
                    > FAILURE_WINDOW.toMillis());
        }
        String id = clientId(exchange);
        FailureRecord record = failures.computeIfAbsent(id, k -> new FailureRecord());
        return record.increment();
    }

    public int failures(ServerWebExchange exchange) {
        FailureRecord record = failures.get(clientId(exchange));
        return record == null ? 0 : record.count.get();
    }

    public void clearFailures(ServerWebExchange exchange) {
        failures.remove(clientId(exchange));
    }

    /** 达到阈值时签发跳过凭证，返回是否签发。 */
    public boolean issueTicket(ServerWebExchange exchange, CaptchaSetting setting) {
        long expiresAt = System.currentTimeMillis()
                + Duration.ofMinutes(setting.getValidatedSkipValidityMinutes()).toMillis();
        String payload = clientId(exchange) + "|" + expiresAt;
        String signature = hmacHex(payload);
        String value = expiresAt + "." + clientId(exchange) + "." + signature;
        ResponseCookie cookie = ResponseCookie.from(TICKET_COOKIE, value)
                .path("/")
                .httpOnly(true)
                .sameSite("Lax")
                .maxAge(Duration.ofMinutes(setting.getValidatedSkipValidityMinutes()))
                .build();
        exchange.getResponse().addCookie(cookie);
        log.warn("Captcha emergency skip ticket issued, failures={}, validMinutes={}",
                failures(exchange), setting.getValidatedSkipValidityMinutes());
        return true;
    }

    /** 校验凭证：签名、有效期、客户端绑定三者全部通过才放行。 */
    public boolean hasValidTicket(ServerWebExchange exchange) {
        var cookie = exchange.getRequest().getCookies().getFirst(TICKET_COOKIE);
        if (cookie == null || cookie.getValue() == null) {
            return false;
        }
        String[] parts = cookie.getValue().split("\\.", -1);
        if (parts.length != 3) {
            return false;
        }
        try {
            long expiresAt = Long.parseLong(parts[0]);
            if (System.currentTimeMillis() > expiresAt) {
                return false;
            }
            String clientId = parts[1];
            if (!clientId.equals(clientId(exchange))) {
                return false;
            }
            String expected = hmacHex(clientId + "|" + expiresAt);
            return MessageDigest.isEqual(
                    expected.getBytes(StandardCharsets.UTF_8),
                    parts[2].getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            log.debug("Invalid captcha skip ticket: {}", e.getMessage());
            return false;
        }
    }

    public void clearTicket(ServerWebExchange exchange) {
        addExpireCookie(exchange.getResponse(), TICKET_COOKIE);
    }

    /** 验证失败后清掉一次性验证码 token，避免前端拿着已消费的 token 反复提交。 */
    public void clearConsumedToken(ServerWebExchange exchange) {
        addExpireCookie(exchange.getResponse(), TOKEN_COOKIE);
    }

    private static void addExpireCookie(ServerHttpResponse response, String name) {
        response.addCookie(ResponseCookie.from(name, "")
                .path("/")
                .httpOnly(true)
                .sameSite("Lax")
                .maxAge(Duration.ZERO)
                .build());
    }

    private String hmacHex(String payload) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            byte[] hash = mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("Unable to sign captcha skip ticket", e);
        }
    }

    private static String sha256Hex(String value) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static final class FailureRecord {
        private final AtomicInteger count = new AtomicInteger();
        private volatile long lastFailure = System.currentTimeMillis();

        int increment() {
            lastFailure = System.currentTimeMillis();
            return count.incrementAndGet();
        }
    }
}

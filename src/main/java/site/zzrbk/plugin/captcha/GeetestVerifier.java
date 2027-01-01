package site.zzrbk.plugin.captcha;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

@Component
public class GeetestVerifier implements CaptchaVerifier {

    private static final Logger log = LoggerFactory.getLogger(GeetestVerifier.class);

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Override
    public boolean supports(CaptchaProvider provider) {
        return provider == CaptchaProvider.GEETEST;
    }

    @Override
    public Mono<Boolean> verify(ServerWebExchange exchange, CaptchaSetting setting) {
        return exchange.getFormData().flatMap(formData -> {
            String lotNumber = formData.getFirst("lot_number");
            String captchaOutput = formData.getFirst("captcha_output");
            String passToken = formData.getFirst("pass_token");
            String genTime = formData.getFirst("gen_time");

            if (lotNumber == null || captchaOutput == null || passToken == null || genTime == null) {
                // 前端显示「验证通过」但服务端收不到字段，多半是隐藏字段插到了别的 form。
                log.warn("Geetest: missing form fields (lot_number={}, captcha_output={}, "
                                + "pass_token={}, gen_time={}), received field names={} "
                                + "- 极验4.0依赖插件注入隐藏字段，请确认已升级到 1.1.1+",
                        lotNumber != null, captchaOutput != null, passToken != null, genTime != null,
                        formData.keySet());
                return Mono.just(false);
            }

            // 从极验控制台复制时常带首尾空格/换行，会直接让 sign_token 校验失败
            String captchaId = setting.getGeetestId();
            String captchaKey = setting.getGeetestKey();
            if (captchaId != null && !captchaId.equals(captchaId.trim())) {
                log.warn("Geetest: captcha id has surrounding whitespace, trimmed automatically");
                captchaId = captchaId.trim();
            }
            if (captchaKey != null && !captchaKey.equals(captchaKey.trim())) {
                log.warn("Geetest: captcha key has surrounding whitespace, trimmed automatically");
                captchaKey = captchaKey.trim();
            }

            if (captchaId == null || captchaKey == null
                    || captchaId.isBlank() || captchaKey.isBlank()) {
                log.error("Geetest: captcha id or key not configured (id set={}, key set={}) "
                                + "- re-check 极验后台 Captcha ID / Captcha Key in plugin settings",
                        captchaId != null && !captchaId.isBlank(),
                        captchaKey != null && !captchaKey.isBlank());
                return Mono.just(false);
            }

            // 极验行为验证第四代 4.0 的 Captcha ID 为 32 位十六进制串。
            // 第三代 3.0 是独立产品，ID/Key 与 4.0 不通用，官方明确不支持兼容参数和 API。
            if (!validCaptchaId(captchaId)) {
                log.error("Geetest: captcha id format invalid (length={}). 本插件只对接极验行为验证"
                                + "第四代 4.0；第三代 3.0 的 Captcha ID/Key 不能直接使用，"
                                + "请在极验后台 4.0 产品下重新获取。",
                        captchaId.length());
                return Mono.just(false);
            }

            if (!genTime.chars().allMatch(Character::isDigit)) {
                log.warn("Geetest: illegal gen_time from client (not a numeric unix timestamp)");
                return Mono.just(false);
            }

            String signToken = hmacSha256(lotNumber, captchaKey);

            String url = "https://gcaptcha4.geetest.com/validate?captcha_id=" + enc(captchaId);
            String body = "lot_number=" + enc(lotNumber)
                    + "&captcha_output=" + enc(captchaOutput)
                    + "&pass_token=" + enc(passToken)
                    + "&gen_time=" + enc(genTime)
                    + "&sign_token=" + enc(signToken);

            return WebClient.create()
                    .post()
                    .uri(url)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .bodyValue(body)
                    .retrieve()
                    .bodyToMono(String.class)
                    .timeout(Duration.ofSeconds(10))
                    .map(this::parseResponse)
                    .onErrorResume(e -> {
                        log.error("Geetest API error (network/timeout/http status): {}", e.toString());
                        return Mono.just(false);
                    });
        }).defaultIfEmpty(false);
    }

    /**
     * 按极验 4.0 官方「响应判定」规范：只有 status=success 且 result=success
     * 且 reason 不是 bypass status 才算正常通过；status=error 是参数/请求级错误。
     * 日志只记录结果码与原因，绝不记录挑战令牌或完整响应。
     */
    Boolean parseResponse(String body) {
        try {
            JsonNode node = objectMapper.readTree(body);
            String status = node.path("status").asText("");
            String result = node.path("result").asText("");
            String reason = node.path("reason").asText("");

            if ("error".equals(status)) {
                log.error("Geetest: request-level error: code={}, msg={} (check captcha id/key "
                                + "and gen_time)",
                        node.path("code").asText(""), node.path("msg").asText(""));
                return false;
            }

            if (!"success".equals(status) || !"success".equals(result)) {
                log.warn("Geetest secondary validation failed: status={}, result={}, reason={}",
                        status, result, reason);
                return false;
            }

            if ("bypass status".equals(reason)) {
                // 极验主动放行（多见于其服务异常）。登录属高风险动作，保守拒绝并给出明确日志，
                // 管理员可开启应急放行或临时切换服务商。
                log.warn("Geetest active bypass (bypass status) - rejected for login; "
                        + "enable emergency skip or switch provider if this persists");
                return false;
            }

            log.debug("Geetest secondary validation success");
            return true;
        } catch (Exception e) {
            log.error("Geetest response parse error", e);
            return false;
        }
    }

    /** 第四代 4.0 的 Captcha ID 固定为 32 位十六进制串。 */
    static boolean validCaptchaId(String id) {
        return id != null && id.matches("(?i)[0-9a-f]{32}");
    }

    /** 供测试与排障使用：只取失败原因，不含任何令牌。 */
    String failureReason(String body) {
        try {
            JsonNode node = objectMapper.readTree(body);
            return node.path("reason").asText("");
        } catch (Exception e) {
            return "";
        }
    }

    private String enc(String value) {
        try {
            return URLEncoder.encode(value, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return value;
        }
    }

    private static String hmacSha256(String data, String key) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            SecretKeySpec secretKey = new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
            mac.init(secretKey);
            byte[] hash = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException("HMAC-SHA256 failed", e);
        }
    }
}

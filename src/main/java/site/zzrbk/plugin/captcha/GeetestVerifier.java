package site.zzrbk.plugin.captcha;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;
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
                diagnostic(exchange, "登录请求中没有极验参数（lot_number 等隐藏字段未提交，"
                        + "或提交到了别的表单）；服务端实际收到："
                        + abbreviate(formData.keySet().toString(), 120));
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
                diagnostic(exchange, "极验 Captcha ID 或 Captcha Key 未配置（请在插件设置里检查）");
                return Mono.just(false);
            }

            // 4.0 常见 ID 是 32 位十六进制，但不同控制台/场景的 ID 格式未必一致。
            // 只做提示，绝不据此拒绝——格式是否正确由极验 /validate 接口判定。
            if (!validCaptchaId(captchaId)) {
                log.warn("Geetest: captcha id is not a 32-char hex string (length={}); "
                                + "continuing to /validate for authoritative result",
                        captchaId.length());
            }

            if (!genTime.chars().allMatch(Character::isDigit)) {
                log.warn("Geetest: illegal gen_time from client (not a numeric unix timestamp)");
                diagnostic(exchange, "gen_time 不是数字时间戳（极验凭证可能被篡改或前端版本不匹配）");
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
                    .map(responseBody -> {
                        boolean ok = parseResponse(responseBody);
                        if (!ok) {
                            diagnostic(exchange, diagnose(responseBody));
                        }
                        return ok;
                    })
                    .onErrorResume(e -> {
                        log.error("Geetest API error (network/timeout/http status): {}", e.toString());
                        if (e instanceof WebClientResponseException wre) {
                            String responseText = abbreviate(wre.getResponseBodyAsString(), 80);
                            // 403/410 常见于 Captcha ID 无效或服务器所在地区/节点不被允许访问极验，
                            // 这类响应不是 JSON，必须在 HTTP 层就解释清楚。
                            diagnostic(exchange, "极验接口返回 HTTP " + wre.getStatusCode().value()
                                    + (responseText.isEmpty() ? "" : "（" + responseText + "）")
                                    + "；常见原因：Captcha ID 无效、服务器所在地区/节点不被允许访问极验。"
                                    + "注意浏览器开代理不影响 Halo 服务器发出的这个请求");
                        } else {
                            diagnostic(exchange, "无法连通极验服务（网络/超时）："
                                    + e.getClass().getSimpleName() + ": " + abbreviate(e.getMessage(), 100)
                                    + "；注意浏览器开代理不影响 Halo 服务器发出的这个请求");
                        }
                        return Mono.just(false);
                    });
        }).switchIfEmpty(Mono.fromSupplier(() -> {
            diagnostic(exchange, "登录表单数据为空，插件无法读取极验参数");
            return false;
        }));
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

    /**
     * 把极验的原始响应翻译成管理员能看懂的一句话，回显到登录页。
     * 只取 status/result/reason/code/msg，绝不输出 captcha_args 或任何令牌。
     */
    static String diagnose(String body) {
        try {
            JsonNode node = new ObjectMapper().readTree(body);
            String status = node.path("status").asText("");
            String result = node.path("result").asText("");
            String reason = node.path("reason").asText("");
            if ("error".equals(status)) {
                return "极验返回请求级错误：code=" + node.path("code").asText("")
                        + "，msg=" + node.path("msg").asText("")
                        + "（通常是 Captcha ID/Key 不匹配或节点不允许访问）";
            }
            if ("fail".equals(result)) {
                return "极验二次校验未通过：" + (reason.isEmpty() ? "未提供原因" : reason)
                        + "（常见：pass_token used / sign_token 校验失败 / 凭证过期）";
            }
            if ("success".equals(result) && "bypass status".equals(reason)) {
                return "极验主动放行（bypass status），插件按安全策略未放行，请开启应急放行或切换服务商";
            }
            return "极验响应结构异常：status=" + (status.isEmpty() ? "缺失" : status)
                    + "，result=" + (result.isEmpty() ? "缺失" : result);
        } catch (Exception e) {
            return "极验响应不是有效 JSON（可能被网络节点/代理拦截，例如 410 unsupported node）";
        }
    }

    /** 把服务端精确原因写入 exchange，由 reject() 回显到登录页。 */
    private static void diagnostic(ServerWebExchange exchange, String message) {
        exchange.getAttributes().put(CaptchaWebFilter.DIAGNOSTIC_KEY, message);
    }

    private static String abbreviate(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() <= max ? value : value.substring(0, max) + "...";
    }

    /** 常见的 4.0 Captcha ID 格式，仅用于提示，绝不作为校验门槛。 */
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

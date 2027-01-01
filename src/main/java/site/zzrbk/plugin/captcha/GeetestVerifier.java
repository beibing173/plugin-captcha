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
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

@Component
public class GeetestVerifier implements CaptchaVerifier {

    private static final Logger log = LoggerFactory.getLogger(GeetestVerifier.class);

    private final ObjectMapper objectMapper = new ObjectMapper();

    /** 最近见过的 lot_number，用于识别同一凭证被重复提交（pass_token 一次性）。 */
    private static final Map<String, Long> SEEN_LOT_NUMBERS = new ConcurrentHashMap<>();
    private static final long LOT_NUMBER_TTL_MS = Duration.ofMinutes(10).toMillis();
    /** 定期清理只用于防止内存无限增长，间隔远大于凭证时效，避免把旧记录清成「全新凭证」。 */
    private static final long CLEANUP_INTERVAL_MS = Duration.ofHours(1).toMillis();
    private static final AtomicLong LAST_CLEANUP = new AtomicLong(System.currentTimeMillis());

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

            long now = System.currentTimeMillis();
            long lastCleanup = LAST_CLEANUP.get();
            if (now - lastCleanup > CLEANUP_INTERVAL_MS
                    && LAST_CLEANUP.compareAndSet(lastCleanup, now)) {
                SEEN_LOT_NUMBERS.entrySet().removeIf(e -> now - e.getValue() > LOT_NUMBER_TTL_MS);
            }
            if (SEEN_LOT_NUMBERS.size() > 2000) {
                SEEN_LOT_NUMBERS.entrySet().removeIf(e -> now - e.getValue() > LOT_NUMBER_TTL_MS);
            }
            Long firstSeen = SEEN_LOT_NUMBERS.putIfAbsent(lotNumber, now);
            if (firstSeen != null) {
                long ageSec = (now - firstSeen) / 1000;
                // 超过 10 分钟窗口的旧凭证不能按「刚刚重复提交」解释：说明登录页长时间没刷新，
                // 浏览器/前端框架把很久以前的凭证留到了现在。两种情形都必须强制重置，
                // 且不能计入失败次数，否则会被「跳过」掩盖。
                if (now - firstSeen > LOT_NUMBER_TTL_MS) {
                    log.warn("Geetest: stale credential resubmitted ({}s ago) - "
                            + "forcing front-end verification reset", ageSec);
                    SEEN_LOT_NUMBERS.put(lotNumber, now);
                    diagnostic(exchange, staleCredentialDiagnostic(ageSec));
                } else {
                    log.warn("Geetest: duplicate lot_number submitted (first seen {}s ago) "
                            + "- pass_token is single-use, forcing front-end verification reset",
                            ageSec);
                    // 13 秒级别的重复提交不是双击，而是上一次登录没成功后页面回到登录页，
                    // 旧凭证残留在表单里被再次提交（浏览器表单恢复 / 极验 SDK 自带隐藏字段 / 表单重建）。
                    diagnostic(exchange, duplicateDiagnostic(ageSec));
                }
                exchange.getAttributes().put(CaptchaWebFilter.FORCE_RESET_KEY, Boolean.TRUE);
                return Mono.just(false);
            }
            // 只记录长度与时间戳，绝不记录任何令牌明文，便于判断是否字段被截断/错配
            log.info("Geetest fingerprint: lot_len={}, out_len={}, pass_len={}, gen_time={}, "
                            + "id_len={}, key_len={}",
                    lotNumber.length(), captchaOutput.length(), passToken.length(), genTime,
                    captchaId.length(), captchaKey.length());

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
                            // 极验判定「凭证已被用过 / 已过期」时同样要让前端强制重置，
                            // 否则下一次提交还会把同一份残留凭证再送一次。
                            if (requiresReset(responseBody)) {
                                exchange.getAttributes().put(
                                        CaptchaWebFilter.FORCE_RESET_KEY, Boolean.TRUE);
                            }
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

    /** 重复提交时给管理员看的诊断文案，独立出来便于回归测试。 */
    static String duplicateDiagnostic(long ageSec) {
        return "同一份极验凭证被重复提交（距上次 " + ageSec
                + " 秒）；极验 pass_token 一次性，重复提交必然失败。常见于登录失败后未重新验证就再次点击登录，"
                + "或浏览器恢复了旧表单值。插件已强制重置验证，请重新完成人机验证后再登录";
    }

    /** 凭证远超时效后又被提交：登录页长时间未刷新，旧凭证被浏览器/前端框架留到了现在。 */
    static String staleCredentialDiagnostic(long ageSec) {
        return "极验凭证是 " + ageSec + " 秒前（约 " + (ageSec / 60)
                + " 分钟前）已提交过的旧凭证；极验 pass_token 一次性且有时效，"
                + "登录页长时间未刷新导致旧凭证被再次提交。插件已强制重置验证，"
                + "请刷新登录页后重新完成人机验证再登录";
    }

    /** 极验判定凭证已被消费/过期/不配套时，前端必须重置，否则会继续复用残留凭证。 */
    static boolean requiresReset(String body) {
        try {
            String reason = new ObjectMapper().readTree(body).path("reason")
                    .asText("").toLowerCase();
            return reason.contains("pass_token") || reason.contains("expire")
                    || reason.contains("used") || reason.contains("lot_number");
        } catch (Exception e) {
            return false;
        }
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
                String r = reason.toLowerCase();
                if (r.contains("pass_token") && r.contains("used")) {
                    return "极验返回 pass_token used：同一凭证已被二次校验消费过（重复提交）。"
                            + "请刷新登录页重新完成验证，不要连续点击登录按钮";
                }
                if (r.contains("pass_token") && (r.contains("error") || r.contains("invalid"))) {
                    return "极验返回 " + reason + "：pass_token 与 lot_number 不配套、被改写或已被使用，"
                            + "通常是同一验证结果被提交多次、页面残留旧凭证或前端组件未重置。"
                            + "请刷新登录页重新验证（本次升级已重写凭证生命周期）";
                }
                if (r.contains("expire") || r.contains("timeout")) {
                    return "极验返回 " + reason + "：凭证已过期，请刷新登录页后尽快完成验证并提交";
                }
                if (r.contains("sign_token")) {
                    return "极验返回 " + reason + "：服务端签名校验失败，"
                            + "多为 Captcha Key 与 Captcha ID 不匹配，或控制台重置过 Key";
                }
                if (r.contains("lot_number")) {
                    return "极验返回 " + reason + "：流水号异常或不匹配，请刷新登录页重新验证";
                }
                return "极验二次校验未通过：" + (reason.isEmpty() ? "未提供原因" : reason);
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

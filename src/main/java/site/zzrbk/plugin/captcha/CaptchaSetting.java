package site.zzrbk.plugin.captcha;

public class CaptchaSetting {

    public static final String GROUP = "basic";
    public static final int LOCAL_CAPTCHA_LENGTH = 6;

    private String provider = "local";
    private Boolean enabled = true;
    private String geetestId = "";
    private String geetestKey = "";
    private String cloudflareSiteKey = "";
    private String cloudflareSecretKey = "";
    // Cap（trycap.dev / capd）：widget 端点形如 https://cap.example.com/<site-key>/
    private String capApiEndpoint = "";
    private String capSecretKey = "";
    private String capWidgetScriptUrl = "";
    // Corptcha（corptcha.com）：官方云端服务，国内节点，无需自建服务端
    private String corptchaSiteKey = "";
    private String corptchaSecret = "";
    private String corptchaApiBaseUrl = "";
    private String corptchaWidgetScriptUrl = "";
    private Integer localCaptchaLength = LOCAL_CAPTCHA_LENGTH;
    private Integer localCaptchaWidth = 130;
    private Integer localCaptchaHeight = 48;

    // 应急跳过：连续验证失败达到阈值后，由管理员在后台开启的放行能力
    private Boolean allowSkip = false;
    private Integer skipAfterFailures = 3;
    private Integer skipValidityMinutes = 10;

    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }

    public Boolean getEnabled() { return enabled; }
    public void setEnabled(Boolean enabled) { this.enabled = enabled; }

    public String getGeetestId() { return geetestId; }
    public void setGeetestId(String geetestId) { this.geetestId = geetestId; }

    public String getGeetestKey() { return geetestKey; }
    public void setGeetestKey(String geetestKey) { this.geetestKey = geetestKey; }

    public String getCloudflareSiteKey() { return cloudflareSiteKey; }
    public void setCloudflareSiteKey(String cloudflareSiteKey) { this.cloudflareSiteKey = cloudflareSiteKey; }

    public String getCloudflareSecretKey() { return cloudflareSecretKey; }
    public void setCloudflareSecretKey(String cloudflareSecretKey) { this.cloudflareSecretKey = cloudflareSecretKey; }

    public String getCapApiEndpoint() { return capApiEndpoint; }
    public void setCapApiEndpoint(String capApiEndpoint) { this.capApiEndpoint = capApiEndpoint; }

    public String getCapSecretKey() { return capSecretKey; }
    public void setCapSecretKey(String capSecretKey) { this.capSecretKey = capSecretKey; }

    public String getCapWidgetScriptUrl() { return capWidgetScriptUrl; }
    public void setCapWidgetScriptUrl(String capWidgetScriptUrl) {
        this.capWidgetScriptUrl = capWidgetScriptUrl;
    }

    /** Cap 服务端校验地址：只允许 http/https，去掉首尾空白并补齐结尾斜杠。 */
    public String getValidatedCapApiEndpoint() {
        if (capApiEndpoint == null) {
            return "";
        }
        String endpoint = capApiEndpoint.trim();
        if (!endpoint.startsWith("https://") && !endpoint.startsWith("http://")) {
            return "";
        }
        if (!endpoint.endsWith("/")) {
            endpoint += "/";
        }
        return endpoint;
    }

    /** widget 脚本地址可留空走官方 CDN；配置时同样只允许 http/https，避免注入非法脚本。 */
    public String getValidatedCapWidgetScriptUrl(String defaultUrl) {
        if (capWidgetScriptUrl == null || capWidgetScriptUrl.isBlank()) {
            return defaultUrl;
        }
        String url = capWidgetScriptUrl.trim();
        return (url.startsWith("https://") || url.startsWith("http://")) ? url : defaultUrl;
    }

    public String getCorptchaSiteKey() { return corptchaSiteKey; }
    public void setCorptchaSiteKey(String corptchaSiteKey) {
        this.corptchaSiteKey = corptchaSiteKey;
    }

    public String getCorptchaSecret() { return corptchaSecret; }
    public void setCorptchaSecret(String corptchaSecret) {
        this.corptchaSecret = corptchaSecret;
    }

    public String getCorptchaApiBaseUrl() { return corptchaApiBaseUrl; }
    public void setCorptchaApiBaseUrl(String corptchaApiBaseUrl) {
        this.corptchaApiBaseUrl = corptchaApiBaseUrl;
    }

    public String getCorptchaWidgetScriptUrl() { return corptchaWidgetScriptUrl; }
    public void setCorptchaWidgetScriptUrl(String corptchaWidgetScriptUrl) {
        this.corptchaWidgetScriptUrl = corptchaWidgetScriptUrl;
    }

    /** Site ID 常带首尾空格/换行，统一清理后再下发给前端或放进校验请求体。 */
    public String getTrimmedCorptchaSiteKey() {
        return corptchaSiteKey == null ? "" : corptchaSiteKey.trim();
    }

    /** 校验服务基址：留空走官方云端，去掉结尾斜杠，只允许 http/https。 */
    public String getValidatedCorptchaApiBaseUrl(String defaultUrl) {
        String url = corptchaApiBaseUrl == null ? "" : corptchaApiBaseUrl.trim();
        if (url.isEmpty()) {
            return defaultUrl;
        }
        if (!url.startsWith("https://") && !url.startsWith("http://")) {
            return defaultUrl;
        }
        while (url.endsWith("/")) {
            url = url.substring(0, url.length() - 1);
        }
        return url.isEmpty() ? defaultUrl : url;
    }

    /** SDK 脚本地址可留空走官方国内 CDN；配置时拒绝非 http/https 地址。 */
    public String getValidatedCorptchaWidgetScriptUrl(String defaultUrl) {
        String url = corptchaWidgetScriptUrl == null ? "" : corptchaWidgetScriptUrl.trim();
        return (url.startsWith("https://") || url.startsWith("http://")) ? url : defaultUrl;
    }

    public Integer getLocalCaptchaLength() { return localCaptchaLength; }
    public void setLocalCaptchaLength(Integer localCaptchaLength) { this.localCaptchaLength = localCaptchaLength; }

    public int getValidatedLocalCaptchaLength() {
        return LOCAL_CAPTCHA_LENGTH;
    }

    public Integer getLocalCaptchaWidth() { return localCaptchaWidth; }
    public void setLocalCaptchaWidth(Integer localCaptchaWidth) { this.localCaptchaWidth = localCaptchaWidth; }

    public Integer getLocalCaptchaHeight() { return localCaptchaHeight; }
    public void setLocalCaptchaHeight(Integer localCaptchaHeight) { this.localCaptchaHeight = localCaptchaHeight; }

    public Boolean getAllowSkip() { return allowSkip; }
    public void setAllowSkip(Boolean allowSkip) { this.allowSkip = allowSkip; }

    public boolean isAllowSkip() { return Boolean.TRUE.equals(allowSkip); }

    public Integer getSkipAfterFailures() { return skipAfterFailures; }
    public void setSkipAfterFailures(Integer skipAfterFailures) { this.skipAfterFailures = skipAfterFailures; }

    /** 跳过阈值限制在 1~20 次，非法配置一律回退到 3 次。 */
    public int getValidatedSkipAfterFailures() {
        if (skipAfterFailures == null || skipAfterFailures < 1 || skipAfterFailures > 20) {
            return 3;
        }
        return skipAfterFailures;
    }

    public Integer getSkipValidityMinutes() { return skipValidityMinutes; }
    public void setSkipValidityMinutes(Integer skipValidityMinutes) {
        this.skipValidityMinutes = skipValidityMinutes;
    }

    /** 凭证有效期限制在 1~60 分钟，非法配置一律回退到 10 分钟。 */
    public int getValidatedSkipValidityMinutes() {
        if (skipValidityMinutes == null || skipValidityMinutes < 1 || skipValidityMinutes > 60) {
            return 10;
        }
        return skipValidityMinutes;
    }

    public CaptchaProvider getProviderEnum() {
        return CaptchaProvider.from(provider);
    }
}

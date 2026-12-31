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

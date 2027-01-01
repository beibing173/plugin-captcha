package site.zzrbk.plugin.captcha;

public enum CaptchaProvider {
    CAP,
    CLOUDFLARE,
    GEETEST,
    LOCAL;

    public static CaptchaProvider from(String name) {
        if ("cap".equalsIgnoreCase(name)) {
            return CAP;
        }
        if ("geetest".equalsIgnoreCase(name)) {
            return GEETEST;
        }
        if ("cloudflare".equalsIgnoreCase(name)) {
            return CLOUDFLARE;
        }
        if ("local".equalsIgnoreCase(name)) {
            return LOCAL;
        }
        return LOCAL;
    }
}

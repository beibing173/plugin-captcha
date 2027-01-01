package site.zzrbk.plugin.captcha;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * 设置表单的条件渲染契约：只有当前选中的服务商字段会出现在后台，
 * 避免以后新增服务商时漏写 if 导致配置页重新变乱。
 */
class SettingSchemaTest {

    private static final Path SETTINGS = Path.of("src/main/resources/extensions/settings.yaml");

    /** 服务商 -> 该服务商专属的配置字段。 */
    private static final Map<String, List<String>> PROVIDER_FIELDS = new LinkedHashMap<>();
    static {
        PROVIDER_FIELDS.put("corptcha", List.of(
            "corptchaSiteKey", "corptchaSecret", "corptchaApiBaseUrl", "corptchaWidgetScriptUrl"));
        PROVIDER_FIELDS.put("cap", List.of(
            "capApiEndpoint", "capSecretKey", "capWidgetScriptUrl"));
        PROVIDER_FIELDS.put("local", List.of("localCaptchaWidth", "localCaptchaHeight"));
        PROVIDER_FIELDS.put("geetest", List.of("geetestId", "geetestKey"));
        PROVIDER_FIELDS.put("cloudflare", List.of("cloudflareSiteKey", "cloudflareSecretKey"));
    }

    private static final Set<String> COMMON_FIELDS =
        Set.of("provider", "enabled", "allowSkip");
    private static final Set<String> SKIP_FIELDS =
        Set.of("skipAfterFailures", "skipValidityMinutes");

    /** 每个 formSchema 直接子节点解析成属性 map，value 保留 YAML 原始字面以便比对表达式。 */
    private static List<Map<String, String>> nodes() throws IOException {
        List<String> lines = Files.readAllLines(SETTINGS);
        int start = lines.indexOf("      formSchema:");
        assertThat(start).as("settings.yaml 必须包含 spec.forms[].formSchema").isGreaterThanOrEqualTo(0);
        List<Map<String, String>> result = new ArrayList<>();
        Map<String, String> current = null;
        for (int i = start + 1; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.startsWith("        - $formkit:")) {
                current = new LinkedHashMap<>();
                current.put("$formkit", line.substring("        - $formkit:".length()).trim());
                result.add(current);
                continue;
            }
            if (current == null) {
                continue;
            }
            // 节点属性固定为 10 空格缩进；options 的子项是 12 空格，不属于节点属性
            if (line.startsWith("          ") && !line.startsWith("            ")
                    && line.contains(":") && !line.trim().startsWith("#")) {
                String trimmed = line.trim();
                int colon = trimmed.indexOf(':');
                current.put(trimmed.substring(0, colon), trimmed.substring(colon + 1).trim());
            }
            if (line.startsWith("    - group:")) {
                break;
            }
        }
        return result;
    }

    private static Map<String, Map<String, String>> byName() throws IOException {
        Map<String, Map<String, String>> map = new LinkedHashMap<>();
        for (Map<String, String> node : nodes()) {
            String name = node.get("name");
            assertThat(name).as("每个节点都要有 name").isNotNull();
            assertThat(map.put(name, node)).as("字段名不能重复: " + name).isNull();
        }
        return map;
    }

    @Test
    void selectingProviderShowsOnlyItsOwnFields() throws IOException {
        Map<String, Map<String, String>> fields = byName();
        Set<String> expected = new LinkedHashSet<>(COMMON_FIELDS);
        expected.addAll(SKIP_FIELDS);
        PROVIDER_FIELDS.values().forEach(expected::addAll);
        assertThat(fields.keySet()).containsExactlyInAnyOrderElementsOf(expected);

        // $get(id).value 依赖显式 id
        assertThat(fields.get("provider").get("id")).isEqualTo("provider");
        assertThat(fields.get("allowSkip").get("id")).isEqualTo("allowSkip");

        for (Map.Entry<String, List<String>> entry : PROVIDER_FIELDS.entrySet()) {
            String expression = "\"$get(provider).value == '" + entry.getKey() + "'\"";
            for (String field : entry.getValue()) {
                Map<String, String> node = fields.get(field);
                assertThat(node.get("if")).as(field + " 必须只在选中对应服务商时显示").isEqualTo(expression);
                assertThat(node.get("key")).as(field + " 条件节点需要显式 key").isEqualTo(field);
                assertThat(node.get("preserve")).as(field + " 隐藏时不能丢掉已填的值").isEqualTo("true");
                assertThat(node.get("value")).as(field + " 需要默认值，Halo 才会初始化 ConfigMap").isNotNull();
            }
        }
    }

    @Test
    void commonAndSkipFieldsAreNotTiedToProvider() throws IOException {
        Map<String, Map<String, String>> fields = byName();
        for (String field : COMMON_FIELDS) {
            assertThat(fields.get(field).get("if")).as(field + " 应该常显").isNull();
        }
        for (String field : SKIP_FIELDS) {
            assertThat(fields.get(field).get("if")).isEqualTo("\"$get(allowSkip).value == true\"");
            assertThat(fields.get(field).get("preserve")).isEqualTo("true");
            assertThat(fields.get(field).get("value")).isNotNull();
        }
    }

    @Test
    void providerOptionsMatchConditionalFields() throws IOException {
        List<String> lines = Files.readAllLines(SETTINGS);
        Set<String> options = new LinkedHashSet<>();
        for (String line : lines) {
            // 选项里的 value 是 14 空格缩进（节点属性 value 只有 10 空格）
            if (line.startsWith("              value: ")) {
                options.add(line.substring("              value: ".length()).trim());
            }
        }
        assertThat(options).containsExactlyInAnyOrderElementsOf(PROVIDER_FIELDS.keySet());
    }

    @Test
    void everySchemaFieldHasASetterInCaptchaSetting() throws IOException {
        Set<String> setters = new LinkedHashSet<>();
        for (Method method : CaptchaSetting.class.getMethods()) {
            if (method.getName().startsWith("set") && method.getParameterCount() == 1) {
                String name = method.getName().substring(3);
                setters.add(Character.toLowerCase(name.charAt(0)) + name.substring(1));
            }
        }
        for (String field : byName().keySet()) {
            assertThat(setters).as("CaptchaSetting 缺少字段 " + field).contains(field);
        }
    }

    @Test
    void versionsStayInSyncAcrossAllFiles() throws IOException {
        String version = Files.readAllLines(Path.of("gradle.properties")).stream()
            .filter(l -> l.startsWith("version="))
            .map(l -> l.substring("version=".length()).trim())
            .findFirst().orElse("");
        assertThat(version).isNotBlank();
        assertThat(Files.readString(Path.of("src/main/resources/plugin.yaml")))
            .contains("version: \"" + version + "\"");
        assertThat(Files.readString(Path.of("src/main/java/site/zzrbk/plugin/captcha/CaptchaWebFilter.java")))
            .contains("PLUGIN_VERSION = \"" + version + "\"");
        assertThat(Files.readString(Path.of("src/main/resources/console/captcha.js")))
            .contains("var SCRIPT_VERSION='" + version + "'");
    }

    @Test
    void allNodesAreDirectChildrenWithDefaultValues() throws IOException {
        // Halo 只从 formSchema 直接子节点中提取同时带 name 和 value 的节点做默认值，
        // 因此条件字段不能嵌套进 group / $el，否则首次安装会拿不到默认值。
        for (Map<String, String> node : nodes()) {
            assertThat(node.get("$formkit")).as("节点类型").isNotNull();
            assertThat(node.get("name")).isNotNull();
            assertThat(node.get("value")).as(node.get("name") + " 缺少默认值").isNotNull();
        }
        int providerFieldCount = PROVIDER_FIELDS.values().stream().mapToInt(List::size).sum();
        assertThat(nodes()).as("节点总数 = 通用 3 + 跳过 2 + 各服务商字段")
            .hasSize(COMMON_FIELDS.size() + SKIP_FIELDS.size() + providerFieldCount);
    }
}

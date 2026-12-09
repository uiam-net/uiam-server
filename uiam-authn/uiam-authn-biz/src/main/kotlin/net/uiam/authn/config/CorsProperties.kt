package net.uiam.authn.config

import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.stereotype.Component

/**
 * CORS 跨域配置（integration-scenarios 078）
 *
 * 此前 `SecurityConfig.corsConfigurationSource()` 硬编码
 * `setAllowCredentials(true) + addAllowedOriginPattern("*")`——任意网站可携带凭据
 * 跨域读取 uiam API 响应；yml 里的 `uiam.security.cors.*` / `unilibs.web.cors.*`
 * 均无代码消费（配置剧场）。本类让 `uiam.security.cors` 真正生效：
 *
 * - `enabled=true` 且 `allowedOrigins` 为空 → **启动失败**（fail-fast，禁止隐式回退通配）；
 * - origins 支持逗号分隔与环境变量注入（`UIAM_CORS_ALLOWED_ORIGINS`），
 *   生产换域名只改配置；
 * - 单独列出 "*" 仍允许（开发期显式选择），但与 allow-credentials 组合时仅按
 *   pattern 放行（等价旧行为），日志会提示收紧。
 *
 * @author UIAM Team
 */
@Component
@ConfigurationProperties(prefix = "uiam.security.cors")
data class CorsProperties(
    /** 是否启用统一 CORS 配置（false 时退回 Spring 默认，无跨域放行） */
    var enabled: Boolean = false,
    /** 允许的来源；逗号分隔，支持 env 注入。enabled=true 时为空 → 启动失败 */
    var allowedOrigins: List<String> = emptyList(),
    /** 允许的方法；逗号分隔，"*" = 全部 */
    var allowedMethods: List<String> = listOf("*"),
    /** 允许的请求头；逗号分隔，"*" = 全部 */
    var allowedHeaders: List<String> = listOf("*"),
    /** 是否携带凭据（Cookie）；与 "*" origin 组合时按 originPattern 处理 */
    var allowCredentials: Boolean = true,
    /** 预检结果缓存秒数 */
    var maxAgeSeconds: Long = 3600
) {

    /** 启动校验：启用但未配来源 = 隐式全开的前奏，直接失败 */
    fun validate() {
        if (enabled && allowedOrigins.isEmpty()) {
            throw IllegalStateException(
                "uiam.security.cors.enabled=true 但 allowed-origins 为空：" +
                    "拒绝隐式通配（078）。请配置具体域名或经 UIAM_CORS_ALLOWED_ORIGINS 注入。"
            )
        }
    }
}

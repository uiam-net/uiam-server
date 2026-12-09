package net.uiam.authn.flow.engine

/**
 * 会话空间作用域内的登录方式可用性（终审 I3 修复的取数形状，spec §五
 * "社交/QR/Passkey 作为 identification / method_chooser stage 的 method_options 下发"）。
 *
 * @property connectorTypes 空间内已启用社交连接器的 connector_type 清单（去重保序）
 * @property passkeyEnabled 空间 passkey 入口开关（[net.uiam.core.domain.entity.SpaceEntity.passkeyEnabled]）
 * @property qrEnabled 扫码登录开关（task-7 口径恒 true：无独立开关列，全 client 开放）
 */
data class FlowLoginMethodAvailability(
    val connectorTypes: List<String> = emptyList(),
    val passkeyEnabled: Boolean = false,
    val qrEnabled: Boolean = true,
)

/**
 * 登录方式可用性端口（终审 I3；Task 11 [FlowResolver] 函数端口同形态的窄端口）。
 *
 * 引擎组装 IDENTIFICATION / METHOD_CHOOSER 的 `method_options` 时经本端口取
 * **既有登录方式可用性来源**（connector 可用列表 + passkey/qr 开关，space 作用域），
 * 替代原先的硬编码 payload——管理员配置的社交连接器由此经公开 API 露出。
 *
 * 生产实现 [SpaceScopedLoginOptionsPort]（复用 LoginOptionsController 背后的
 * 同一 service 逻辑）；会话无空间上下文（spaceInternalId=null）时按安全默认值降级
 * （无社交、passkey 关闭、qr 开放）——防止无空间上下文的 `/login` 渲染出不可用的 Passkey 按钮。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
fun interface FlowLoginOptionsPort {
    /** 按会话固化的空间内部 id 解析可用性；null = 无空间上下文（无社交、passkey=false、qr=true） */
    fun resolve(spaceInternalId: Long?): FlowLoginMethodAvailability
}

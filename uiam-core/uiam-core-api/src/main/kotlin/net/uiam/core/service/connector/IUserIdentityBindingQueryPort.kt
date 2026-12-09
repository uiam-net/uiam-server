package net.uiam.core.service.connector

/**
 * 用户身份源绑定查询端口（offboarding P13）
 *
 * core 域（离职交接盘点）需要知道用户绑定了哪些外部身份源；实现由
 * connector 模块提供（connector-core 依赖 core，反向用端口接口解耦，
 * 沿 IUserRoleQueryService 的桥接模式）。消费方以 ObjectProvider 注入——
 * connector 模块不在运行装配中时端口不可用，盘点该 section 降级标注。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
interface IUserIdentityBindingQueryPort {

    /**
     * @param userId 成员所属 identity 的内部 id（`connector_social_bindings.user_id` 的口径），不是 membership id
     * @return 绑定简报列表（accountLabel 已掩码，不透出完整第三方 id）
     */
    fun listBindings(userId: Long): List<UserIdentityBindingBrief>
}

/**
 * 绑定简报
 */
data class UserIdentityBindingBrief(
    /** 连接器/提供方类型（如 wechat/github） */
    val connectorType: String?,

    /** 第三方账号掩码标签（前 4 位 + ***；未知为 null） */
    val accountLabel: String?
)

package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 权限操作类型枚举
 *
 * 定义权限支持的操作类型
 *
 * @author UIAM Team
 * @since 2026-02-08
 */
enum class PermissionActionEnum(val code: String, val description: String) {


    // ========== 基础 CRUD 操作 ==========

    /**
     * 创建 - 创建新资源
     */
    CREATE("create", "创建"),

    /**
     * 读取 - 查看单个资源详情
     */
    READ("read", "查看"),

    /**
     * 更新 - 修改资源
     */
    UPDATE("update", "更新"),

    /**
     * 删除 - 删除资源
     */
    DELETE("delete", "删除"),

    /**
     * 列表 - 查看资源列表
     */
    LIST("list", "列表"),

    // ========== 高级操作 ==========

    /**
     * 导出 - 导出数据
     */
    EXPORT("export", "导出"),

    /**
     * 导入 - 导入数据
     */
    IMPORT("import", "导入"),

    /**
     * 审批 - 审批操作
     */
    APPROVE("approve", "审批"),

    /**
     * 批准 - 批准操作
     */
    GRANT("grant", "批准"),

    /**
     * 拒绝 - 拒绝操作
     */
    DENY("deny", "拒绝"),

    /**
     * 启用 - 启用资源
     */
    ENABLE("enable", "启用"),

    /**
     * 禁用 - 禁用资源
     */
    DISABLE("disable", "禁用"),

    /**
     * 暂停 - 暂停资源
     */
    SUSPEND("suspend", "暂停"),

    /**
     * 激活 - 激活资源
     */
    ACTIVATE("activate", "激活"),

    /**
     * 重置 - 重置资源（如密码）
     */
    RESET("reset", "重置"),

    /**
     * 配置 - 配置资源
     */
    CONFIG("config", "配置"),

    /**
     * 分配 - 分配资源（如角色分配）
     */
    ASSIGN("assign", "分配"),

    /**
     * 撤销 - 撤销资源（如权限撤销）
     */
    REVOKE("revoke", "撤销"),

    /**
     * 批量操作 - 批量处理
     */
    BATCH("batch", "批量操作"),

    /**
     * 所有 - 通配符权限（表示所有操作）
     */
    ALL("*", "所有");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): PermissionActionEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        private val map = entries.associateBy { it.code }
        fun fromCode(code: String): PermissionActionEnum? = map[code]

        /**
         * 获取标准 CRUD 操作
         */
        fun getCrudActions(): List<PermissionActionEnum> {
            return listOf(CREATE, READ, UPDATE, DELETE, LIST)
        }

        /**
         * 获取所有操作代码
         */
        fun getAllCodes(): List<String> {
            return entries.map { it.code }
        }
    }
}

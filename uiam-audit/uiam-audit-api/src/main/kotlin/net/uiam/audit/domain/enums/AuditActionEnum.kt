package net.uiam.audit.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 审计操作枚举
 *
 * @author UIAM Team
 */
enum class AuditActionEnum(val code: String, val description: String) {

    // 认证相关
    LOGIN("LOGIN", "用户登录"),
    LOGOUT("LOGOUT", "用户登出"),
    LOGIN_FAILED("LOGIN_FAILED", "登录失败"),
    PASSWORD_CHANGE("PASSWORD_CHANGE", "密码修改"),
    PASSWORD_RESET("PASSWORD_RESET", "密码重置"),
    MFA_ENABLE("MFA_ENABLE", "启用多因素认证"),
    MFA_DISABLE("MFA_DISABLE", "禁用多因素认证"),

    // CRUD 操作
    CREATE("CREATE", "创建"),
    READ("READ", "查询"),
    UPDATE("UPDATE", "更新"),
    DELETE("DELETE", "删除"),
    BATCH_CREATE("BATCH_CREATE", "批量创建"),
    BATCH_UPDATE("BATCH_UPDATE", "批量更新"),
    BATCH_DELETE("BATCH_DELETE", "批量删除"),
    IMPORT("IMPORT", "导入"),
    EXPORT("EXPORT", "导出"),

    // 权限相关
    GRANT_ROLE("GRANT_ROLE", "授予角色"),
    REVOKE_ROLE("REVOKE_ROLE", "撤销角色"),
    GRANT_PERMISSION("GRANT_PERMISSION", "授予权限"),
    REVOKE_PERMISSION("REVOKE_PERMISSION", "撤销权限"),

    // 账户相关
    ENABLE("ENABLE", "启用"),
    DISABLE("DISABLE", "禁用"),
    LOCK("LOCK", "锁定"),
    UNLOCK("UNLOCK", "解锁"),

    // 系统相关
    CONFIG_CHANGE("CONFIG_CHANGE", "配置变更"),
    SYSTEM_START("SYSTEM_START", "系统启动"),
    SYSTEM_STOP("SYSTEM_STOP", "系统停止"),

    // 安全相关（P0 多租户隔离方案 S6）
    TENANT_VIOLATION("TENANT_VIOLATION", "租户隔离违规"),
    TENANT_MISMATCH("TENANT_MISMATCH", "租户身份不匹配"),
    TOKEN_REFRESH("TOKEN_REFRESH", "令牌刷新"),
    TENANT_SWITCH("TENANT_SWITCH", "切换企业"),
    FORCE_LOGOUT("FORCE_LOGOUT", "强制登出"),
    SECRET_ROTATE("SECRET_ROTATE", "应用密钥轮换"),
    SECRET_RESET("SECRET_RESET", "应用密钥重置"),
    SECRET_REVOKE("SECRET_REVOKE", "应用密钥吊销"),
    // 006：/oidc/revoke（RFC 7009）端点撤销
    TOKEN_REVOKE("TOKEN_REVOKE", "撤销令牌"),

    // Agent 工具调用（agent-principal P6 落库 TOOL_CALL 审计行；RSQL 白名单过滤需要）
    TOOL_CALL("TOOL_CALL", "工具调用"),

    // Legacy ERP sidecar 桥接（bridge-proxy 审计行）。RSQL 的 action 选择器以本枚举为
    // 白名单（AuditLogRsqlFilterAdapter），写侧必须落本成员的 code 值、查侧才能
    // `filter=action==ERP_PROXY_INVOKE` 等值命中——自由串入库即不可查（Task 12 复审修正）
    ERP_PROXY_INVOKE("ERP_PROXY_INVOKE", "ERP 代理调用");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): AuditActionEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        fun fromCode(code: String): AuditActionEnum? {
            return entries.find { it.code == code }
        }
    }
}

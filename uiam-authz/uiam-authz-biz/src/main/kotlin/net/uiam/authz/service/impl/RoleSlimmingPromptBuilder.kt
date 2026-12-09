package net.uiam.authz.service.impl

import tools.jackson.databind.json.JsonMapper

/**
 * 角色瘦身顾问 prompt 组装（role-mining S6）。
 *
 * 纯序列化：输入是服务层已分类（usage_status 三分口径）的 digest 行；LLM 只能引用
 * 数据内出现的 role_code / permission code（防注入 + 白名单钳制见 Parser）。
 * SYSTEM_PROMPT 含 JSON 输出样例（满足 json mode 要求）。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
object RoleSlimmingPromptBuilder {

    /** user prompt 内权限名截断长度（P9 同款口径） */
    const val NAME_SNIPPET_LENGTH = 40

    val SYSTEM_PROMPT: String = buildString {
        append("你是企业 IAM 的角色治理顾问。输入是角色 × 绑定权限 × 持有者使用的确定性统计矩阵，")
        append("每个权限行带 usage_status（never_used=持有者从未使用；dormant=窗口内休眠；active=窗口内活跃）、")
        append("total_use_count、member_count、active_member_count、last_used_days_ago、holder_count。\n")
        append("规则：\n")
        append("1) 只能引用输入数据中出现的 role_code 和 permission code，禁止编造或改写；\n")
        append("2) unused_codes 只能包含 usage_status=never_used 的权限；borderline_codes 只能包含 usage_status=dormant 的权限；\n")
        append("3) verdict 只有 KEEP（保留）与 TRIM（建议从角色移除未使用权限）两种；")
        append("verdict=TRIM 当且仅当该角色存在 never_used 权限；holder_count=0 的空角色优先提示 TRIM；\n")
        append("4) rationale 用中文简述证据（使用量、成员覆盖、角色业务语义推测），不做确定性数据之外的断言；\n")
        append("5) 使用按角色持有者归因，多角色成员的使用会重复计入每个角色，结论措辞要体现这一不确定性。\n")
        append("只输出 JSON 对象：")
        append("{\"summary\":\"总体分析\",\"recommendations\":[{\"role_code\":\"数据内角色码\",\"verdict\":\"KEEP或TRIM\",")
        append("\"unused_codes\":[\"数据内权限码\"],\"borderline_codes\":[\"数据内权限码\"],\"rationale\":\"理由\"}]}，")
        append("不要输出 JSON 以外的任何文字。")
    }

    private val mapper = JsonMapper.builder().build()

    /** prompt 词表：枚举码 → LLM 语汇（服务层与 Resp 均用枚举码，只有此处转换） */
    private val PROMPT_STATUS = mapOf(
        "NEVER_USED" to "never_used",
        "DORMANT" to "dormant",
        "ACTIVE" to "active",
    )

    /** 服务层预分类后的单行 digest（usageStatus 为枚举码；口径唯一来源在 RoleMiningService.classify） */
    data class DigestRow(
        val roleCode: String,
        val roleName: String?,
        val holderCount: Int,
        val permissionCode: String,
        val permissionName: String?,
        val method: String,
        val path: String,
        val usageStatus: String,
        val totalUseCount: Long,
        val memberCount: Int,
        val activeMemberCount: Int,
        val lastUsedDaysAgo: Long?,
    )

    /** 组装 user prompt：按角色分组的矩阵（保持传入排序） */
    fun buildUserPrompt(rows: List<DigestRow>): String = buildString {
        appendLine("## 观察矩阵（角色 → 绑定权限 → 持有者使用）")
        rows.groupBy { it.roleCode }.forEach { (_, group) ->
            appendLine(mapper.writeValueAsString(roleDigest(group)))
        }
    }

    private fun roleDigest(group: List<DigestRow>): Map<String, Any?> {
        val first = group.first()
        return linkedMapOf(
            "role_code" to first.roleCode,
            "role_name" to (first.roleName ?: first.roleCode),
            "holder_count" to first.holderCount,
            "permissions" to group.map { row ->
                linkedMapOf(
                    "code" to row.permissionCode,
                    "name" to (row.permissionName?.take(NAME_SNIPPET_LENGTH) ?: row.permissionCode),
                    "method" to row.method,
                    "path" to row.path,
                    "usage_status" to (PROMPT_STATUS[row.usageStatus] ?: "used"),
                    "total_use_count" to row.totalUseCount,
                    "member_count" to row.memberCount,
                    "active_member_count" to row.activeMemberCount,
                    "last_used_days_ago" to row.lastUsedDaysAgo,
                )
            },
        )
    }
}

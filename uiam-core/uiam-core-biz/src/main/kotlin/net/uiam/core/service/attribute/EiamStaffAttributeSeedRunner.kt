package net.uiam.core.service.attribute

import org.jooq.DSLContext
import org.slf4j.LoggerFactory
import org.springframework.boot.ApplicationArguments
import org.springframework.boot.ApplicationRunner
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.stereotype.Component
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.db.tables.TenantSpaces
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.enums.AttributeCategoryEnum
import net.uiam.metadata.attribute.domain.enums.AttributeSourceEnum
import net.uiam.metadata.attribute.domain.enums.AttributeValueTypeEnum
import net.uiam.metadata.attribute.repository.AttributeRepository

/**
 * eiam 空间员工档案扩展属性种子（启动 ensure，等保 P2 uuid 锚配套）。
 *
 * <p>背景：嵌入 uiam 模式下员工档案（staffSn/workNo/position/remark/avatarUrl）
 * 不再落 CRM 本地表，经 {@code PUT /admv1/spaces/{spaceId}/users/{id}} 的
 * {@code custom_fields} 写入 uiam——属性定义缺席时该端点 400，档案推送全链失败。
 * 本 runner 在每次启动时为全部 eiam 模式空间补种五个内置字段，幂等（fieldKey
 * 已存在即跳过，零写）。
 *
 * <p>字段清单（category=custom、valueType=text、source=builtin、非必填）：
 * staff_sn（员工编号）/ work_no（工号）/ position（职位）/ remark（备注）/
 * avatar_url（头像 URL）。
 *
 * <p>开关 {@code uiam.custom-field.eiam-staff-seed.enabled}（默认开）：既有部署
 * 不希望自动补种时可显式关闭。
 *
 * @author UIAM Team
 * @since 2026-10-16
 */
@Component
@ConditionalOnProperty(
    name = ["uiam.custom-field.eiam-staff-seed.enabled"],
    havingValue = "true",
    matchIfMissing = true,
)
open class EiamStaffAttributeSeedRunner(
    private val dsl: DSLContext,
    private val attributeRepository: AttributeRepository,
) : ApplicationRunner {

    private val logger = LoggerFactory.getLogger(EiamStaffAttributeSeedRunner::class.java)

    private val s = TenantSpaces.TENANT_SPACES

    /**
     * 五字段定义（fieldKey to 显示名）：对齐 外部档案契约的档案四字段
     * + 头像；全部 text、非必填、非 filterable（过滤面后续按需再开）。
     */
    open val staffFields: List<Pair<String, String>> = listOf(
        "staff_sn" to "员工编号",
        "work_no" to "工号",
        "position" to "职位",
        "remark" to "备注",
        "avatar_url" to "头像 URL",
    )

    override fun run(args: ApplicationArguments) {
        val spaces = runWithoutTenantFilter { listEiamSpaces() }
        if (spaces.isEmpty()) {
            logger.info("EIAM staff attribute seed: no eiam spaces, nothing to do")
            return
        }

        var created = 0
        for ((tenantId, spaceId) in spaces) {
            try {
                created += runWithoutTenantFilter { seedSpace(tenantId, spaceId) }
            } catch (ex: RuntimeException) {
                // 单空间失败不阻断启动（下次启动幂等重试）
                logger.warn(
                    "EIAM staff attribute seed: tenant={} space={} 失败跳过 ({})",
                    tenantId, spaceId, ex.message,
                )
            }
        }
        if (created > 0) {
            logger.info("EIAM staff attribute seed: 补种 {} 个字段（{} 个 eiam 空间）", created, spaces.size)
        }
    }

    /** 全部活跃 eiam 空间（tenantId, spaceId）。open 供单测覆写。 */
    open fun listEiamSpaces(): List<Pair<Long, Long>> =
        dsl.select(s.TENANT_ID, s.ID)
            .from(s)
            .where(s.MODE.eq("eiam"))
            .and(s.STATUS.eq(1))
            .and(s.DELETED_AT.isNull)
            .fetch { row -> row[s.TENANT_ID] to row[s.ID] }

    /** 单空间幂等补种，返回新建字段数。open 供单测覆写。 */
    open fun seedSpace(tenantId: Long, spaceId: Long): Int {
        var created = 0
        for ((fieldKey, displayName) in staffFields) {
            val existing = attributeRepository.findByFieldKey(tenantId, spaceId, fieldKey)
            if (existing != null && existing.deletedAt == null) {
                continue
            }
            attributeRepository.insert(
                AttributeEntity(
                    tenantId = tenantId,
                    spaceId = spaceId,
                    fieldKey = fieldKey,
                    displayName = displayName,
                    category = AttributeCategoryEnum.CUSTOM.code,
                    valueType = AttributeValueTypeEnum.TEXT.code,
                    required = false,
                    filterable = false,
                    listVisible = false,
                    source = AttributeSourceEnum.BUILTIN.code,
                    objectType = "USER",
                    sortOrder = 0,
                )
            )
            created++
        }
        return created
    }
}

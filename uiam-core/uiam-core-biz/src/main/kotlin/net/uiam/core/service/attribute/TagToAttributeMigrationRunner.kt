package net.uiam.core.service.attribute

import org.jooq.DSLContext
import org.jooq.Record
import org.slf4j.LoggerFactory
import org.springframework.boot.ApplicationArguments
import org.springframework.boot.ApplicationRunner
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.stereotype.Component
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.entity.AttributeOptionEntity
import net.uiam.metadata.attribute.domain.enums.AttributeCategoryEnum
import net.uiam.metadata.attribute.domain.enums.AttributeSourceEnum
import net.uiam.metadata.attribute.domain.enums.AttributeValueTypeEnum
import net.uiam.metadata.attribute.repository.AttributeRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.db.tables.IdentityTagRelations
import net.uiam.db.tables.IdentityTags
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tools.jackson.databind.json.JsonMapper

// ================================ 迁移输入/输出模型（纯数据） ================================

/** 迁移输入：identity_tags 活行（deleted_at is null，已按 sort/created_at 排序）。 */
data class TagRow(val id: Long, val uuid: String?, val name: String, val color: String?)

/** 迁移输入：identity_tag_relations 行（append-only，按租户读取）。 */
data class TagRelationRow(val tagId: Long, val targetType: String, val targetId: Long)

/**
 * 迁移规划（纯函数产物，可单测）。
 *
 * @property labelField 待新建的 LABEL 字段；null = 字段已存在（幂等跳过建字段）
 * @property options 待插入的增量选项（tag → option，optionValue = tag.uuid ?: "tag_${tag.id}"，color = tag.color）
 * @property mergesByMembershipId membershipId -> 待合并的 `{"f_<fieldId>":[optionValue,...]}` JSON
 */
data class TagMigrationPlan(
    val labelField: AttributeEntity?,
    val options: List<AttributeOptionEntity>,
    val mergesByMembershipId: Map<Long, String>,
)

// ================================ 纯函数规划器 ================================

/**
 * 标签 → LABEL 扩展属性迁移规划器（纯函数，无 Spring/jOOQ 依赖）。
 *
 * 规则（设计文档 §8 + Task 17 brief）：
 * - `existingField` 非空（field_key=migrated_tags 已存在）→ [TagMigrationPlan.labelField] 为
 *   null，只补增量；`existingOptionValues` 中已有的 optionValue 不再重复建选项。
 * - 选项：optionValue = tag.uuid（稳定 token，缺省回退 `tag_<id>`）、label = tag.name、
 *   color = tag.color。
 * - 关系展开：targetType=membership → 直接 targetId；targetType=identity → 经
 *   `membershipsByIdentity`（调用方已按同租户同空间过滤构建）展开；其它 targetType 与
 *   指向本空间不存在 tag 的关系一律忽略（不抛）。
 * - 同一 membership 的多 tag 值做数组并集去重，一次 merge 传**完整并集**文档
 *   （mergeExtensions 为 RFC 7396 浅合并，数组整体替换，老值必须随文档带回）。
 * - 幂等零写：只有被**新选项**触碰的 membership 才产出 merge；仅含既有选项值的
 *   membership 视为首轮已迁移，跳过。
 *
 * @param newFieldId 新建字段预生成的雪花 id（用于 merge token 与选项外键，insert 前即确定）；
 *        `existingField` 非空时忽略
 */
object TagMigrationPlanner {

    /** 迁移字段 field_key（设计文档 §8）。 */
    const val MIGRATED_FIELD_KEY = "migrated_tags"

    /** 迁移字段 display_name（设计文档 §8）。 */
    const val MIGRATED_FIELD_DISPLAY_NAME = "标签"

    /** relation 目标类型：成员关系（targetId = membershipId）。 */
    const val TARGET_TYPE_MEMBERSHIP = "membership"

    /** relation 目标类型：身份（targetId = identityId，经 membershipsByIdentity 展开）。 */
    const val TARGET_TYPE_IDENTITY = "identity"

    private val jsonMapper = JsonMapper.builder().findAndAddModules().build()

    fun plan(
        tenantId: Long,
        spaceId: Long,
        existingField: AttributeEntity?,
        tags: List<TagRow>,
        relations: List<TagRelationRow>,
        membershipsByIdentity: Map<Long, List<Long>>,
        existingOptionValues: Set<String> = emptySet(),
        newFieldId: Long? = null,
    ): TagMigrationPlan {
        val fieldId = existingField?.id
            ?: newFieldId
            ?: error("新建迁移字段必须预生成 fieldId（传入 newFieldId）")

        // 1. tag → option（增量：optionValue 已存在或本轮重复的不重复生成）
        val optionValueByTagId = linkedMapOf<Long, String>()
        val options = mutableListOf<AttributeOptionEntity>()
        val newOptionValues = mutableSetOf<String>()
        tags.forEachIndexed { index, tag ->
            val optionValue = optionValue(tag)
            optionValueByTagId[tag.id] = optionValue
            if (optionValue !in existingOptionValues && optionValue !in newOptionValues) {
                newOptionValues += optionValue
                options += AttributeOptionEntity(
                    tenantId = tenantId,
                    spaceId = spaceId,
                    fieldId = fieldId,
                    optionLabel = tag.name,
                    optionValue = optionValue,
                    optionColor = tag.color,
                    sortOrder = index,
                )
            }
        }

        // 2. relations → 各 membership 的取值并集（重复绑定去重；未知 targetType / 非本空间 tag 忽略）
        val valuesByMembershipId = linkedMapOf<Long, LinkedHashSet<String>>()
        val touchedMemberships = mutableSetOf<Long>()
        for (relation in relations) {
            val optionValue = optionValueByTagId[relation.tagId] ?: continue
            val membershipIds = when (relation.targetType) {
                TARGET_TYPE_MEMBERSHIP -> listOf(relation.targetId)
                TARGET_TYPE_IDENTITY -> membershipsByIdentity[relation.targetId].orEmpty()
                else -> emptyList()
            }
            for (membershipId in membershipIds) {
                valuesByMembershipId.getOrPut(membershipId) { linkedSetOf() }.add(optionValue)
                if (optionValue in newOptionValues) {
                    touchedMemberships += membershipId
                }
            }
        }

        // 3. merge 文档：仅被新值触碰的 membership 产出（幂等二次运行零写），文档为完整并集
        val token = AttributeValueValidator.token(fieldId)
        val mergesByMembershipId = linkedMapOf<Long, String>()
        for ((membershipId, values) in valuesByMembershipId) {
            if (membershipId !in touchedMemberships) continue
            mergesByMembershipId[membershipId] =
                jsonMapper.writeValueAsString(mapOf(token to values.toList()))
        }

        // 4. LABEL 字段定义（existingField 非空 → null，幂等跳过建字段）
        val labelField = if (existingField == null) {
            AttributeEntity(
                id = fieldId,
                tenantId = tenantId,
                spaceId = spaceId,
                fieldKey = MIGRATED_FIELD_KEY,
                displayName = MIGRATED_FIELD_DISPLAY_NAME,
                category = AttributeCategoryEnum.LABEL.code,
                valueType = AttributeValueTypeEnum.MULTISELECT.code,
                required = false,
                filterable = true,
                listVisible = true,
                source = AttributeSourceEnum.TAG_MIGRATION.code,
            )
        } else {
            null
        }

        return TagMigrationPlan(labelField, options, mergesByMembershipId)
    }

    /** optionValue = tag.uuid（稳定 token），空/缺省回退 `tag_<id>`。 */
    private fun optionValue(tag: TagRow): String =
        tag.uuid?.takeIf { it.isNotBlank() } ?: "tag_${tag.id}"
}

// ================================ 启动迁移 Runner ================================

/**
 * 存量标签 → LABEL 扩展属性迁移 runner（Task 17，设计文档 §8）。
 *
 * 直读 identity_tags / identity_tag_relations 生成表（旧 repository 已退役，表保留一版），
 * 逐 (tenant, space) 迁移为 `migrated_tags` LABEL 字段 + 选项 + membership extensions 合并。
 *
 * 契约：
 * - 开关 `uiam.custom-field.tag-migration.enabled`：application.yml 已提供该键且默认 true，
 *   即**默认执行迁移**；显式设为 false（或配置键完全缺失，matchIfMissing=false）才不装配本 runner；
 * - 幂等可重跑：字段已存在只补增量（新 tag 选项 / 被新值触碰的 membership merge）；
 * - identity 目标仅展开到**同租户同空间**的活 membership（listMembershipsByIdentity + 过滤）；
 * - 每空间独立 try-catch，异常 warn 不阻断启动；结束输出汇总计数。
 *
 * jOOQ 直读（[listTagSpaces]/[readTags]/[readRelations]）为 open 成员，便于单测以
 * 子类覆写注入桩数据（仓储本身走 Mockito）。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Component
@ConditionalOnProperty(
    name = ["uiam.custom-field.tag-migration.enabled"],
    havingValue = "true",
    matchIfMissing = false,
)
open class TagToAttributeMigrationRunner(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
    private val attributeRepository: AttributeRepository,
    private val membershipRepository: MembershipRepository,
) : ApplicationRunner {

    private val logger = LoggerFactory.getLogger(TagToAttributeMigrationRunner::class.java)

    private val t = IdentityTags.IDENTITY_TAGS
    private val r = IdentityTagRelations.IDENTITY_TAG_RELATIONS

    override fun run(args: ApplicationArguments) {
        val spaces = runWithoutTenantFilter { listTagSpaces() }
        if (spaces.isEmpty()) {
            logger.info("Tag migration: no active identity_tags rows, nothing to do")
            return
        }

        var fieldsCreated = 0
        var optionsInserted = 0
        var mergesApplied = 0
        for ((tenantId, spaceId) in spaces) {
            try {
                val result = runWithoutTenantFilter { migrateSpace(tenantId, spaceId) }
                fieldsCreated += result.fieldsCreated
                optionsInserted += result.optionsInserted
                mergesApplied += result.mergesApplied
                logger.info(
                    "Tag migration: tenant={} space={} labelFieldCreated={} optionsInserted={} membershipMerges={}",
                    tenantId, spaceId, result.fieldsCreated, result.optionsInserted, result.mergesApplied,
                )
            } catch (e: Exception) {
                logger.warn("Tag migration: tenant={} space={} failed, skipped (startup continues)", tenantId, spaceId, e)
            }
        }
        logger.info(
            "Tag migration finished: spaces={} labelFieldsCreated={} optionsInserted={} membershipMerges={}",
            spaces.size, fieldsCreated, optionsInserted, mergesApplied,
        )
    }

    // ================================ 每空间迁移 ================================

    private data class SpaceMigrationResult(
        val fieldsCreated: Int,
        val optionsInserted: Int,
        val mergesApplied: Int,
    )

    private fun migrateSpace(tenantId: Long, spaceId: Long): SpaceMigrationResult {
        val tags = readTags(tenantId, spaceId)
        if (tags.isEmpty()) {
            return SpaceMigrationResult(0, 0, 0)
        }

        val relations = readRelations(tenantId)
        val existingField =
            attributeRepository.findByFieldKey(tenantId, spaceId, TagMigrationPlanner.MIGRATED_FIELD_KEY)
        val existingOptionValues = existingField?.id
            ?.let { attributeRepository.listOptionsByFieldId(it) }
            ?.mapNotNull { it.optionValue }
            ?.toSet()
            ?: emptySet()
        val membershipsByIdentity = buildMembershipsByIdentity(tenantId, spaceId, relations)

        val plan = TagMigrationPlanner.plan(
            tenantId = tenantId,
            spaceId = spaceId,
            existingField = existingField,
            tags = tags,
            relations = relations,
            membershipsByIdentity = membershipsByIdentity,
            existingOptionValues = existingOptionValues,
            newFieldId = if (existingField == null) snowflakeIdGenerator.nextId() else null,
        )

        var fieldsCreated = 0
        plan.labelField?.let { field ->
            // sortOrder 追加到空间字段列表末尾（同 AttributeServiceImpl 建字段约定）
            field.sortOrder = (attributeRepository.listBySpace(tenantId, spaceId).maxOfOrNull { it.sortOrder } ?: -1) + 1
            attributeRepository.insert(field)
            fieldsCreated = 1
        }
        plan.options.forEach { attributeRepository.insertOption(it) }
        plan.mergesByMembershipId.forEach { (membershipId, partialJson) ->
            membershipRepository.mergeExtensions(membershipId, partialJson)
        }

        return SpaceMigrationResult(fieldsCreated, plan.options.size, plan.mergesByMembershipId.size)
    }

    // ================================ 读侧（jOOQ 直读生成表） ================================

    /** identity_tags 全部活行的 distinct (tenant_id, space_id)。open 供单测覆写注入桩数据。 */
    open fun listTagSpaces(): List<Pair<Long, Long>> =
        dsl.selectDistinct(t.TENANT_ID, t.SPACE_ID)
            .from(t)
            .where(t.DELETED_AT.isNull)
            .fetch(::mapSpace)

    /** 本空间活行 tags（sort/created_at 稳定排序）。open 供单测覆写注入桩数据。 */
    open fun readTags(tenantId: Long, spaceId: Long): List<TagRow> =
        dsl.select(t.ID, t.UUID, t.NAME, t.COLOR)
            .from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.SPACE_ID.eq(spaceId))
            .and(t.DELETED_AT.isNull)
            .orderBy(t.SORT.asc(), t.CREATED_AT.asc(), t.ID.asc())
            .fetch(::mapTagRow)

    /**
     * identity_tag_relations 无 space_id、无软删（append-only），按租户整读，
     * 规划器忽略非本空间 tag。open 供单测覆写注入桩数据。
     */
    open fun readRelations(tenantId: Long): List<TagRelationRow> =
        dsl.select(r.TAG_ID, r.TARGET_TYPE, r.TARGET_ID)
            .from(r)
            .where(r.TENANT_ID.eq(tenantId))
            .fetch(::mapRelationRow)

    /** identity 目标展开：该租户该空间的全部活 membership id（repo 已过滤 deleted_at）。 */
    private fun buildMembershipsByIdentity(
        tenantId: Long,
        spaceId: Long,
        relations: List<TagRelationRow>,
    ): Map<Long, List<Long>> {
        val identityIds = relations.asSequence()
            .filter { it.targetType == TagMigrationPlanner.TARGET_TYPE_IDENTITY }
            .map { it.targetId }
            .toSet()
        return identityIds.associateWith { identityId ->
            membershipRepository.listMembershipsByIdentity(identityId)
                .filter { it.tenantId == tenantId && it.spaceId == spaceId }
                .mapNotNull { it.id }
        }
    }

    // ================================ Record 映射 ================================

    private fun mapSpace(record: Record): Pair<Long, Long> =
        record.get(t.TENANT_ID) to record.get(t.SPACE_ID)

    private fun mapTagRow(record: Record): TagRow = TagRow(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        name = record.get(t.NAME),
        color = record.get(t.COLOR),
    )

    private fun mapRelationRow(record: Record): TagRelationRow = TagRelationRow(
        tagId = record.get(r.TAG_ID),
        targetType = record.get(r.TARGET_TYPE),
        targetId = record.get(r.TARGET_ID),
    )
}

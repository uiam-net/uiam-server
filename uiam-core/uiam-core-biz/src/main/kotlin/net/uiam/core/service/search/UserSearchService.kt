package net.uiam.core.service.search

import org.jooq.SortField
import org.springframework.stereotype.Service
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.convert.toUserResp
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.enums.AttributeValueTypeEnum
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.query.UserSearchCondition
import net.uiam.core.domain.query.UserSearchCriteria
import net.uiam.core.domain.query.UserSearchGroup
import net.uiam.core.domain.resp.UserResp
import net.uiam.core.exception.throwError
import net.uiam.metadata.attribute.repository.AttributeRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.search.MembershipFilterCompiler
import net.uiam.core.service.authz.IRoleUuidResolver
import net.uiam.metadata.attribute.service.AttributeServiceImpl
import net.uiam.core.service.attribute.IMembershipAttributeValuesService
import net.uiam.db.tables.IdentityMemberships
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 成员高级搜索服务（Task 14）。
 *
 * 管线（顺序即失败顺序）：
 * 1. 上下文：[RequestContext.requireTenantId] + 空间上下文（X-Space-Id 经 SpaceContextFilter 绑定,
 *    缺失 → INVALID_PARAMETER,同 AttributeController.scope 先例）;
 * 2. 遍历条件树收集 role_uuid / field_uuid 叶子（含嵌套组,去重）;
 *    role_uuid 经 [IRoleUuidResolver] 解析（authz-biz 桥接,解析器缺位 fail-closed）,
 *    未知 / 跨租户 / 已删除角色 → ATTRIBUTE_SEARCH_INVALID;
 * 3. [AttributeServiceImpl.validateSearchFields] 校验字段存在 + 归属 + filterable;
 * 4. 选项型字段批量取选项,组装 fieldId → (optionUuid → optionValue) 翻译表;
 * 5. [MembershipFilterCompiler] 编译条件树（编译器不查库,翻译表由本服务喂入）,
 *    与基线谓词（tenant + space + 软删）AND;
 * 6. sortBy 白名单映射为 jOOQ [SortField]（不拼接 SQL 文本）,白名单外 → ATTRIBUTE_SEARCH_INVALID,
 *    默认 created_at desc;
 * 7. [MembershipRepository.pageMembershipsByCondition] 分页 → enrichListValues（仅 list_visible,
 *    Task 12）→ toUserResp → [PageResult]。
 *
 * 空 filter 树（root.conditions 为空）合法 = 纯浏览,只走基线谓词,不触发解析/校验。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Service
class UserSearchService(
    private val membershipRepository: MembershipRepository,
    private val attributeService: AttributeServiceImpl,
    private val attributeRepository: AttributeRepository,
    private val fieldValuesService: IMembershipAttributeValuesService,
    private val membershipFilterCompiler: MembershipFilterCompiler,
    private val tenantRepository: TenantRepository,
    private val roleUuidResolver: IRoleUuidResolver? = null,
) {

    private val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

    fun search(criteria: UserSearchCriteria): PageResult<UserResp> {
        // 1) 上下文：tenant 必须在上下文,space 缺失即拒绝（扩展属性是空间级资源）
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.getSpaceId()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "缺少空间上下文")

        // 2) 空树 = 纯浏览,不编译;非空树先收集叶子翻译表
        val hasFilter = criteria.root.conditions.isNotEmpty()
        val roleUuids = LinkedHashSet<String>()
        val fieldUuids = LinkedHashSet<String>()
        if (hasFilter) {
            collectLeaves(criteria.root, roleUuids, fieldUuids)
        }

        // 3) role_uuid 解析:未知 / 跨租户 / 已删除 → 41409;解析器缺位 fail-closed
        val roleIdsByRoleUuid: Map<String, List<Long>> = roleUuids.associateWith { roleUuid ->
            val roleId = roleUuidResolver?.findRoleIdByUuid(tenantId, roleUuid)
                ?: throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "未知的角色: $roleUuid")
            listOf(roleId)
        }

        // 4) 字段元数据校验(存在 + 归属当前租户/空间 + filterable)
        val fieldsByUuid: Map<String, AttributeEntity> =
            if (fieldUuids.isEmpty()) emptyMap()
            else attributeService.validateSearchFields(tenantId, spaceId, fieldUuids)

        // 5) 选项翻译表(仅选项型字段批量取,非选项型不查)
        val optionValuesByFieldId = buildOptionValuesByFieldId(fieldsByUuid.values)

        // 6) 编译 + 基线谓词(与 Task 5 仓储显式谓词风格一致)
        var condition = t.TENANT_ID.eq(tenantId)
            .and(t.SPACE_ID.eq(spaceId))
            .and(t.DELETED_AT.isNull)
        if (hasFilter) {
            condition = condition.and(
                membershipFilterCompiler.compile(criteria.root, fieldsByUuid, optionValuesByFieldId, roleIdsByRoleUuid)
            )
        }

        // 7) 排序白名单 → jOOQ SortField
        val sortFields = resolveSort(criteria.sortBy, criteria.sortDirection)

        // 8) 分页查询 + 列表回填(list_visible)+ 响应映射
        val page = membershipRepository.pageMembershipsByCondition(condition, sortFields, criteria.pageNum, criteria.pageSize)
        val tenantUuid = tenantRepository.findTenantById(tenantId)?.uuid
        val enrichedValues = fieldValuesService.enrichListValues(page.data)
        val records = page.data.map { membership ->
            toUserResp(membership, tenantUuid).apply { customFields = enrichedValues[membership.id] }
        }
        return PageResult.of(records, page.pagination.total, page.pagination.page, page.pagination.size)
    }

    // ================================ 叶子收集 ================================

    /** 递归遍历条件树（含嵌套组）,收集 role_uuid 叶的 uuid 值与扩展属性 uuid,顺序稳定、去重。 */
    private fun collectLeaves(group: UserSearchGroup, roleUuids: MutableSet<String>, fieldUuids: MutableSet<String>) {
        for (node in group.conditions) {
            if (node.isGroup) {
                collectLeaves(UserSearchGroup(node.logic!!, node.conditions.orEmpty()), roleUuids, fieldUuids)
            } else if (node.field == "role_uuid") {
                collectRoleUuidValues(node, roleUuids)
            } else if (node.fieldUuid != null) {
                fieldUuids.add(node.fieldUuid!!)
            }
        }
    }

    /**
     * role_uuid 叶的取值收集:仅 eq/in 有值语义（其他操作符由编译器报 41409）;
     * 值归一规则与编译器 valueAsString 一致（String/Number/Boolean 容错）,
     * 类型非法的值交给编译器抛对应错误,这里不重复校验。
     */
    private fun collectRoleUuidValues(node: UserSearchCondition, out: MutableSet<String>) {
        when (node.operator?.lowercase()) {
            "eq" -> node.value.asStringOrNull()?.let(out::add)
            "in" -> (node.value as? List<*>)?.forEach { value -> value.asStringOrNull()?.let(out::add) }
        }
    }

    private fun Any?.asStringOrNull(): String? = when (this) {
        is String -> this
        is Number, is Boolean -> toString()
        else -> null
    }

    // ================================ 选项翻译表 ================================

    /** 选项型字段（select/multiselect）批量取选项,组装 fieldId → (optionUuid → optionValue)。 */
    private fun buildOptionValuesByFieldId(fields: Collection<AttributeEntity>): Map<Long, Map<String, String>> {
        val optionFieldIds = fields
            .filter { AttributeValueTypeEnum.fromCode(it.valueType)?.isOptionBased == true }
            .mapNotNull { it.id }
            .toSet()
        if (optionFieldIds.isEmpty()) return emptyMap()
        return attributeRepository.listOptionsByFieldIds(optionFieldIds)
            .mapValues { (_, options) ->
                options.mapNotNull { option ->
                    val uuid = option.uuid ?: return@mapNotNull null
                    val value = option.optionValue ?: return@mapNotNull null
                    uuid to value
                }.toMap()
            }
    }

    // ================================ 排序白名单 ================================

    /**
     * sortBy 白名单映射:created_at/updated_at/username/display_name,方向 asc/desc;
     * 白名单外 / 方向非法 → ATTRIBUTE_SEARCH_INVALID（搜索语义错误）;
     * 缺省 created_at desc。映射产物为 jOOQ [SortField],不拼接 SQL 文本。
     */
    private fun resolveSort(sortBy: String?, sortDirection: String?): Collection<SortField<*>> {
        val direction = sortDirection?.lowercase()
        throwError(
            should = direction != null && direction != "asc" && direction != "desc",
            errorCode = ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
            "排序方向必须为 asc 或 desc: %s", sortDirection
        )
        val column = when (sortBy?.lowercase()) {
            null, "created_at" -> t.CREATED_AT
            "updated_at" -> t.UPDATED_AT
            "username" -> t.USERNAME
            "display_name" -> t.DISPLAY_NAME
            else -> throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "不支持的排序字段: %s", sortBy)
        }
        return listOf(if (direction == "asc") column.asc() else column.desc())
    }
}

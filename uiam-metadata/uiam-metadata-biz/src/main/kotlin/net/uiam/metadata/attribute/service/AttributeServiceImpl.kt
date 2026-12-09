package net.uiam.metadata.attribute.service

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.core.context.RequestContext
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.entity.AttributeOptionEntity
import net.uiam.metadata.attribute.domain.entity.AttributeRolePermissionEntity
import net.uiam.metadata.attribute.domain.enums.AttributeCategoryEnum
import net.uiam.metadata.attribute.domain.enums.AttributeSourceEnum
import net.uiam.metadata.attribute.domain.enums.AttributeValueTypeEnum
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.metadata.attribute.domain.req.CreateAttributeReq
import net.uiam.metadata.attribute.domain.req.CreateOptionReq
import net.uiam.metadata.attribute.domain.req.UpdateAttributeReq
import net.uiam.metadata.attribute.domain.req.UpdateOptionReq
import net.uiam.metadata.attribute.domain.resp.AttributeOptionResp
import net.uiam.metadata.attribute.domain.resp.AttributeResp
import net.uiam.metadata.attribute.domain.resp.AttributeRolePermissionResp
import net.uiam.core.exception.throwError
import net.uiam.metadata.attribute.repository.AttributeRepository
import net.uiam.metadata.attribute.repository.AttributeRolePermissionRepository
import net.uiam.metadata.attribute.search.AttributeRsqlFilterAdapter
import net.uiam.metadata.attribute.service.AttributeValueCascadePort
import net.uiam.core.service.authz.IRoleUuidResolver
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.UuidUtils

/**
 * 扩展属性服务实现
 *
 * 关键语义（Task 10 契约）：
 * - create：fieldKey 空间内活行唯一（409）；category=label 必须 valueType=multiselect；
 *   枚举非法 → 400；source 默认 custom；sortOrder 追加到末尾。
 * - update：patch 语义（null = 不改）；fieldKey/category/valueType 不可变，改 → 400。
 * - delete：级联顺序（binding）——软删字段 → clearExtensionKeyFromAllMemberships("f_<id>")
 *   → 选项逐个软删 → 角色覆盖行物理删；整体事务。
 * - reorder：提交 uuid 列表必须与活行集合完全相等（多/少/重复 → 400），按列表序写 0..n。
 * - resolveAccess：纯函数（伴生对象），Task 12 值链路复用。
 * - validateSearchFields：返回 fieldUuid → Entity（Entity 类型不进 core-api 接口，
 *   同 IMembershipInternalService 先例挂在本实现类上）。
 * - roleUuid ↔ roleId 双向翻译经 [IRoleUuidResolver]（authz-biz 桥接实现，
 *   同 IUserRoleQueryService 先例）；以可选构造参数注入，authz 未装配时 fail-closed。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Service
open class AttributeServiceImpl(
    private val attributeRepository: AttributeRepository,
    private val rolePermissionRepository: AttributeRolePermissionRepository,
    private val valueCascade: AttributeValueCascadePort,
    private val roleUuidResolver: IRoleUuidResolver? = null
) : IAttributeService {

    // ================================ 字段定义 ================================

    @Transactional
    override fun create(tenantId: Long, spaceId: Long, req: CreateAttributeReq): AttributeResp {
        val category = AttributeCategoryEnum.fromCode(req.category)
            ?: throwError(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID, "未知的字段类别: ${req.category}")
        val valueType = AttributeValueTypeEnum.fromCode(req.valueType)
            ?: throwError(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID, "未知的值类型: ${req.valueType}")

        throwError(
            should = category == AttributeCategoryEnum.LABEL && valueType != AttributeValueTypeEnum.MULTISELECT,
            errorCode = ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID,
            "标签字段(label)的值类型必须是 multiselect"
        )

        attributeRepository.findByFieldKey(tenantId, spaceId, req.fieldKey)?.let {
            throwError(ErrorCodeEnum.ATTRIBUTE_KEY_DUPLICATED, "字段键已存在: ${req.fieldKey}")
        }

        val nextSortOrder = (attributeRepository.listBySpace(tenantId, spaceId).maxOfOrNull { it.sortOrder } ?: -1) + 1
        val operator = RequestContext.getUserId()
        val entity = AttributeEntity(
            uuid = UuidUtils.generateV7(),
            tenantId = tenantId,
            spaceId = spaceId,
            fieldKey = req.fieldKey,
            displayName = req.displayName,
            category = category.code,
            valueType = valueType.code,
            required = req.required,
            filterable = req.filterable,
            listVisible = req.listVisible,
            source = AttributeSourceEnum.CUSTOM.code,
            objectType = "USER",
            sortOrder = nextSortOrder,
            createdBy = operator,
            updatedBy = operator
        )
        attributeRepository.insert(entity)
        // 新建字段尚无选项，直接返回空选项列表
        return toResp(entity, emptyList())
    }

    @Transactional
    override fun update(tenantId: Long, spaceId: Long, fieldUuid: String, req: UpdateAttributeReq): AttributeResp {
        val field = requireField(tenantId, spaceId, fieldUuid)

        // 不可变字段守卫：请求出现且与现值不同 → 400
        if (req.fieldKey != null && req.fieldKey != field.fieldKey) {
            throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "fieldKey 创建后不可修改")
        }
        if (req.category != null && req.category != field.category) {
            throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "category 创建后不可修改")
        }
        if (req.valueType != null && req.valueType != field.valueType) {
            throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "valueType 创建后不可修改")
        }

        // patch：null = 不改
        req.displayName?.let { field.displayName = it }
        req.required?.let { field.required = it }
        req.filterable?.let { field.filterable = it }
        req.listVisible?.let { field.listVisible = it }
        req.sortOrder?.let { field.sortOrder = it }
        field.updatedBy = RequestContext.getUserId()

        attributeRepository.update(field)
        return toResp(field)
    }

    @Transactional
    override fun delete(tenantId: Long, spaceId: Long, fieldUuid: String): Boolean {
        val field = requireField(tenantId, spaceId, fieldUuid)
        val fieldId = requireFieldId(field, fieldUuid)
        val deletedBy = RequestContext.getUserId()

        // 级联顺序（binding）：软删字段 → 清理全部成员扩展值 → 选项逐个软删 → 角色覆盖行物理删
        attributeRepository.softDelete(fieldId, deletedBy)
        valueCascade.clearValuesForToken(tenantId, spaceId, field.storageToken())
        attributeRepository.listOptionsByFieldId(fieldId).forEach { option ->
            attributeRepository.softDeleteOption(option.id ?: error("选项 id 缺失"), deletedBy)
        }
        rolePermissionRepository.deleteByFieldId(tenantId, spaceId, fieldId)
        return true
    }

    @Transactional
    override fun reorder(tenantId: Long, spaceId: Long, fieldUuids: List<String>) {
        val activeFields = attributeRepository.listBySpace(tenantId, spaceId)
        val activeUuids = activeFields.mapNotNull { it.uuid }.toSet()

        throwError(
            should = fieldUuids.size != fieldUuids.toSet().size || fieldUuids.toSet() != activeUuids,
            errorCode = ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
            "排序列表必须恰好覆盖全部启用字段（不允许多、少或重复）"
        )

        val idByUuid = activeFields.associate { it.uuid to requireFieldId(it, it.uuid.orEmpty()) }
        attributeRepository.updateSortOrders(
            fieldUuids.withIndex().associate { (index, uuid) -> idByUuid.getValue(uuid) to index }
        )
    }

    override fun list(
        tenantId: Long,
        spaceId: Long,
        keyword: String?,
        category: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AttributeResp> {
        val page = attributeRepository.page(tenantId, spaceId, keyword, category, pageNum, pageSize)
        val optionFieldIds = page.data.filter { isOptionBased(it.valueType) }.mapNotNull { it.id }
        val optionsByFieldId =
            if (optionFieldIds.isEmpty()) emptyMap()
            else attributeRepository.listOptionsByFieldIds(optionFieldIds)
        val resps = page.data.map { toResp(it, optionsByFieldId[it.id] ?: emptyList()) }
        return PageResult.of(resps, page.pagination.total, page.pagination.page, page.pagination.size)
    }

    override fun listByFilter(
        tenantId: Long,
        spaceId: Long,
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AttributeResp> {
        val extra = listOfNotNull(
            AttributeRsqlFilterAdapter.parse(filter),
            AttributeRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }
        val page = attributeRepository.pageByFilter(
            tenantId = tenantId,
            spaceId = spaceId,
            extraCondition = extra,
            orderBy = AttributeRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize
        )
        val optionFieldIds = page.data.filter { isOptionBased(it.valueType) }.mapNotNull { it.id }
        val optionsByFieldId =
            if (optionFieldIds.isEmpty()) emptyMap()
            else attributeRepository.listOptionsByFieldIds(optionFieldIds)
        val resps = page.data.map { toResp(it, optionsByFieldId[it.id] ?: emptyList()) }
        return PageResult.of(resps, page.pagination.total, page.pagination.page, page.pagination.size)
    }

    override fun getByUuid(tenantId: Long, spaceId: Long, fieldUuid: String): AttributeResp {
        return toResp(requireField(tenantId, spaceId, fieldUuid))
    }

    override fun listFieldsWithRoleAccess(tenantId: Long, spaceId: Long, roleIds: List<Long>): List<AttributeResp> {
        return attributeRepository.listBySpace(tenantId, spaceId)
            .filter { field ->
                val overrides = if (roleIds.isEmpty()) {
                    emptyList()
                } else {
                    rolePermissionRepository.listByFieldAndRoles(tenantId, spaceId, field.id ?: 0L, roleIds)
                }
                resolveAccess(overrides = overrides).visible
            }
            .map { toResp(it) }
    }

    // ================================ 选项管理 ================================

    @Transactional
    override fun createOption(
        tenantId: Long,
        spaceId: Long,
        fieldUuid: String,
        req: CreateOptionReq
    ): AttributeOptionResp {
        val field = requireField(tenantId, spaceId, fieldUuid)
        val fieldId = requireFieldId(field, fieldUuid)

        val nextSortOrder = req.sortOrder
            ?: (attributeRepository.listOptionsByFieldId(fieldId).maxOfOrNull { it.sortOrder } ?: -1) + 1
        val operator = RequestContext.getUserId()
        val entity = AttributeOptionEntity(
            uuid = UuidUtils.generateV7(),
            tenantId = tenantId,
            spaceId = spaceId,
            fieldId = fieldId,
            optionLabel = req.label,
            optionValue = req.value?.takeIf { it.isNotBlank() } ?: req.label,
            optionColor = req.color,
            sortOrder = nextSortOrder,
            createdBy = operator,
            updatedBy = operator
        )
        attributeRepository.insertOption(entity)
        return toOptionResp(entity)
    }

    @Transactional
    override fun updateOption(
        tenantId: Long,
        spaceId: Long,
        optionUuid: String,
        req: UpdateOptionReq,
        clearColor: Boolean
    ): AttributeOptionResp {
        val option = requireOption(tenantId, spaceId, optionUuid)
        req.label?.let { option.optionLabel = it }
        req.value?.let { option.optionValue = it }
        // merge-patch 三态：显式 "color": null = 置空（clearColor），非空值覆盖，缺失不改
        if (clearColor) {
            option.optionColor = null
        } else {
            req.color?.let { option.optionColor = it }
        }
        req.sortOrder?.let { option.sortOrder = it }
        option.updatedBy = RequestContext.getUserId()
        attributeRepository.updateOption(option)
        return toOptionResp(option)
    }

    @Transactional
    override fun deleteOption(tenantId: Long, spaceId: Long, optionUuid: String): Boolean {
        val option = requireOption(tenantId, spaceId, optionUuid)
        attributeRepository.softDeleteOption(option.id ?: error("选项 id 缺失"), RequestContext.getUserId())
        return true
    }

    // ================================ 角色权限 ================================

    @Transactional
    override fun upsertRolePermission(
        tenantId: Long,
        spaceId: Long,
        fieldUuid: String,
        roleUuid: String,
        visible: Boolean,
        editable: Boolean
    ): Boolean {
        val field = requireField(tenantId, spaceId, fieldUuid)
        val fieldId = requireFieldId(field, fieldUuid)
        val roleId = resolveRoleUuid(tenantId, spaceId, roleUuid)

        rolePermissionRepository.upsert(
            AttributeRolePermissionEntity(
                tenantId = tenantId,
                spaceId = spaceId,
                fieldId = fieldId,
                roleId = roleId,
                visible = visible,
                editable = editable,
                createdBy = RequestContext.getUserId()
            )
        )
        return true
    }

    @Transactional
    override fun deleteRolePermission(tenantId: Long, spaceId: Long, fieldUuid: String, roleUuid: String): Boolean {
        val field = requireField(tenantId, spaceId, fieldUuid)
        val fieldId = requireFieldId(field, fieldUuid)
        val roleId = resolveRoleUuid(tenantId, spaceId, roleUuid)
        return rolePermissionRepository.deleteByFieldAndRole(tenantId, spaceId, fieldId, roleId) > 0
    }

    override fun listRolePermissions(
        tenantId: Long,
        spaceId: Long,
        fieldUuid: String
    ): List<AttributeRolePermissionResp> {
        val field = requireField(tenantId, spaceId, fieldUuid)
        val fieldId = requireFieldId(field, fieldUuid)
        val overrides = rolePermissionRepository.listByFieldId(tenantId, spaceId, fieldId)
        if (overrides.isEmpty()) {
            return emptyList()
        }
        // 覆盖行内部以 roleId 存储，响应契约 uuid 寻址：批量反查回填 role_uuid；
        // 角色已被删除的陈旧行（反查不到 uuid）跳过，雪花 id 不外泄
        val uuidByRoleId = roleUuidResolver
            ?.findRoleUuidsByRoleIds(tenantId, overrides.mapNotNull { it.roleId }.distinct())
            ?: emptyMap()
        return overrides.mapNotNull { override ->
            val roleId = override.roleId ?: return@mapNotNull null
            val roleUuid = uuidByRoleId[roleId] ?: return@mapNotNull null
            AttributeRolePermissionResp(
                roleUuid = roleUuid,
                visible = override.visible,
                editable = override.editable
            )
        }
    }

    // ================================ 搜索字段校验 ================================

    /**
     * 搜索前校验：字段存在 + 归属当前租户/空间 + filterable。
     *
     * Entity 返回类型不进 core-api 接口（同 IMembershipInternalService 先例），
     * 搜索编译管线（Task 13/14）从本实现类消费：fieldUuid → Entity（含雪花 id，供 token 编译）。
     */
    fun validateSearchFields(tenantId: Long, spaceId: Long, fieldUuids: Set<String>): Map<String, AttributeEntity> {
        val result = LinkedHashMap<String, AttributeEntity>()
        for (fieldUuid in fieldUuids) {
            val field = attributeRepository.findByUuid(fieldUuid)
                ?: throwError(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND, "扩展属性不存在: $fieldUuid")
            throwError(
                should = field.tenantId != tenantId || field.spaceId != spaceId,
                errorCode = ErrorCodeEnum.ATTRIBUTE_NOT_FOUND,
                "扩展属性不存在: $fieldUuid"
            )
            throwError(
                should = !field.filterable,
                errorCode = ErrorCodeEnum.ATTRIBUTE_NOT_FILTERABLE,
                "字段不支持搜索: ${field.displayName ?: fieldUuid}"
            )
            result[fieldUuid] = field
        }
        return result
    }

    // ================================ 解析接缝 ================================

    /**
     * roleUuid → roleId 解析接缝。
     *
     * 经注入的 [IRoleUuidResolver]（authz-biz 的 RoleUuidResolverImpl 桥接实现，
     * 同 IUserRoleQueryService 先例）按 tenantId 显式校验角色存在；
     * 解析器未装配（authz 模块缺位）或角色不存在 / 已删除 / 不属于当前租户
     * 一律 fail-closed（ROLE_NOT_FOUND）。
     * upsertRolePermission / deleteRolePermission 均经此解析。
     * spaceId 当前不参与（authz 角色为租户级资源，无 space 维度），保留参数以稳定接缝签名。
     */
    protected open fun resolveRoleUuid(tenantId: Long, spaceId: Long, roleUuid: String): Long =
        roleUuidResolver?.findRoleIdByUuid(tenantId, roleUuid)
            ?: throwError(ErrorCodeEnum.ROLE_NOT_FOUND, "角色不存在: $roleUuid")

    // ================================ 私有辅助 ================================

    private fun requireField(tenantId: Long, spaceId: Long, fieldUuid: String): AttributeEntity {
        val field = attributeRepository.findByUuid(fieldUuid)
            ?: throwError(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND, "扩展属性不存在: $fieldUuid")
        throwError(
            should = field.tenantId != tenantId || field.spaceId != spaceId,
            errorCode = ErrorCodeEnum.ATTRIBUTE_NOT_FOUND,
            "扩展属性不存在: $fieldUuid"
        )
        return field
    }

    private fun requireOption(tenantId: Long, spaceId: Long, optionUuid: String): AttributeOptionEntity {
        val option = attributeRepository.findOptionByUuid(optionUuid)
            ?: throwError(ErrorCodeEnum.ATTRIBUTE_OPTION_NOT_FOUND, "字段选项不存在: $optionUuid")
        throwError(
            should = option.tenantId != tenantId || option.spaceId != spaceId,
            errorCode = ErrorCodeEnum.ATTRIBUTE_OPTION_NOT_FOUND,
            "字段选项不存在: $optionUuid"
        )
        return option
    }

    private fun requireFieldId(field: AttributeEntity, fieldUuid: String): Long =
        field.id ?: throwError(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND, "扩展属性不存在: $fieldUuid")

    private fun isOptionBased(valueType: String?): Boolean =
        AttributeValueTypeEnum.fromCode(valueType)?.isOptionBased == true

    /** 单字段响应组装：选项型字段现场取选项，非选项型为 null；[prefetched] 供列表页批量预取。 */
    private fun toResp(
        entity: AttributeEntity,
        prefetched: List<AttributeOptionEntity>? = null
    ): AttributeResp {
        val options = if (isOptionBased(entity.valueType)) {
            (prefetched ?: attributeRepository.listOptionsByFieldId(entity.id ?: 0L)).map(::toOptionResp)
        } else {
            null
        }
        return AttributeResp(
            uuid = entity.uuid,
            fieldKey = entity.fieldKey,
            displayName = entity.displayName,
            category = entity.category,
            valueType = entity.valueType,
            required = entity.required,
            filterable = entity.filterable,
            listVisible = entity.listVisible,
            source = entity.source,
            sortOrder = entity.sortOrder,
            options = options
        )
    }

    private fun toOptionResp(entity: AttributeOptionEntity): AttributeOptionResp =
        AttributeOptionResp(
            uuid = entity.uuid,
            label = entity.optionLabel,
            value = entity.optionValue,
            color = entity.optionColor,
            sortOrder = entity.sortOrder
        )

    companion object {
        /**
         * 角色 → 字段访问权限解析（纯函数，服务内部 + Task 12 值链路门禁复用）。
         *
         * 规则：
         * - 无覆盖行 → 继承默认（visible=true, editable=true）
         * - 有覆盖行 → visible = 任一覆盖行 visible；editable = visible && 任一覆盖行 editable
         */
        fun resolveAccess(
            defaultVisible: Boolean = true,
            defaultEditable: Boolean = true,
            overrides: List<AttributeRolePermissionEntity>
        ): AttributeAccess {
            if (overrides.isEmpty()) {
                return AttributeAccess(visible = defaultVisible, editable = defaultEditable)
            }
            val visible = overrides.any { it.visible }
            return AttributeAccess(visible = visible, editable = visible && overrides.any { it.editable })
        }
    }
}

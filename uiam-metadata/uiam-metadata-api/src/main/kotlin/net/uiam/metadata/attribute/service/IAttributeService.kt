package net.uiam.metadata.attribute.service

import net.uiam.metadata.attribute.domain.req.CreateAttributeReq
import net.uiam.metadata.attribute.domain.req.CreateOptionReq
import net.uiam.metadata.attribute.domain.req.UpdateAttributeReq
import net.uiam.metadata.attribute.domain.req.UpdateOptionReq
import net.uiam.metadata.attribute.domain.resp.AttributeOptionResp
import net.uiam.metadata.attribute.domain.resp.AttributeResp
import net.uiam.metadata.attribute.domain.resp.AttributeRolePermissionResp
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 扩展属性服务（定义 CRUD / 排序 / 级联删除 / 角色访问解析 / 搜索字段校验）
 *
 * 模块约定：本接口只出现 DTO 类型（同 IMembershipBaseService 先例）。
 * 返回 Entity 的方法（validateSearchFields: Map&lt;fieldUuid, AttributeEntity&gt;）
 * 定义在 biz 模块的 [AttributeServiceImpl] 上（同 IMembershipInternalService 先例，
 * core-api 不引用 Entity 类型）。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
interface IAttributeService {

    /**
     * 创建字段（fieldKey 空间内活行唯一；label 类别必须 multiselect；source 默认 custom）
     */
    fun create(tenantId: Long, spaceId: Long, req: CreateAttributeReq): AttributeResp

    /**
     * 部分更新（patch 语义：null = 不改；fieldKey/category/valueType 不可变，尝试修改 → 400）
     */
    fun update(tenantId: Long, spaceId: Long, fieldUuid: String, req: UpdateAttributeReq): AttributeResp

    /**
     * 软删字段并级联：值清理（clearExtensionKeyFromAllMemberships）→ 选项软删 → 权限物理删
     */
    fun delete(tenantId: Long, spaceId: Long, fieldUuid: String): Boolean

    /**
     * 全量排序：提交 uuid 列表必须恰好覆盖全部活行字段（多/少/重复 → 400）
     */
    fun reorder(tenantId: Long, spaceId: Long, fieldUuids: List<String>)

    /**
     * 分页列表（keyword 匹配 fieldKey/displayName；category 过滤）
     */
    fun list(
        tenantId: Long,
        spaceId: Long,
        keyword: String?,
        category: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AttributeResp>

    /**
     * 分页列表（统一查询标准）。
     *
     * @param filter AND-only RSQL（biz 层白名单编译，非法输入报 INVALID_PARAMETER）
     * @param q 关键词（匹配 field_key/display_name）
     * @param sort 排序（`a,-b` 逗号分隔，白名单校验；默认 sort_order asc）
     */
    fun listByFilter(
        tenantId: Long,
        spaceId: Long,
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AttributeResp>

    /**
     * 按 uuid 取详情（带选项）
     */
    fun getByUuid(tenantId: Long, spaceId: Long, fieldUuid: String): AttributeResp

    /**
     * 当前角色集合可见的字段列表（resolveAccess 解析：无覆盖行继承默认）
     */
    fun listFieldsWithRoleAccess(tenantId: Long, spaceId: Long, roleIds: List<Long>): List<AttributeResp>

    /**
     * 创建选项（校验父字段存在 + 归属当前空间）
     */
    fun createOption(tenantId: Long, spaceId: Long, fieldUuid: String, req: CreateOptionReq): AttributeOptionResp

    /**
     * 更新选项（patch 语义）
     */
    fun updateOption(tenantId: Long, spaceId: Long, optionUuid: String, req: UpdateOptionReq, clearColor: Boolean = false): AttributeOptionResp

    /**
     * 软删选项（已存值保留可读）
     */
    fun deleteOption(tenantId: Long, spaceId: Long, optionUuid: String): Boolean

    /**
     * 角色覆盖行 upsert（roleUuid → roleId 解析见实现类接缝说明）
     */
    fun upsertRolePermission(
        tenantId: Long,
        spaceId: Long,
        fieldUuid: String,
        roleUuid: String,
        visible: Boolean,
        editable: Boolean
    ): Boolean

    /**
     * 删除角色覆盖行（恢复继承字段默认）
     */
    fun deleteRolePermission(tenantId: Long, spaceId: Long, fieldUuid: String, roleUuid: String): Boolean

    /**
     * 字段的角色覆盖行列表
     */
    fun listRolePermissions(tenantId: Long, spaceId: Long, fieldUuid: String): List<AttributeRolePermissionResp>
}

/**
 * 角色 → 字段访问权限解析结果
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class AttributeAccess(
    val visible: Boolean,
    val editable: Boolean
)

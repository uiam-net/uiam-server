package net.uiam.core.controller.tenant

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.core.controller.BaseController
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.UserFilterEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.req.CreateUserFilterReq
import net.uiam.core.domain.req.UpdateUserFilterReq
import net.uiam.core.domain.resp.UserFilterResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.UserFilterRepository
import net.uiam.core.search.UserFilterRsqlFilterAdapter
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper

/**
 * 保存筛选 Controller（Task 15，`/admv1/user-filters`）。
 *
 * 薄层直连仓储（同既有薄层控制器风格），两条硬契约：
 * - **owner 强制会话用户**：请求体无 owner 字段，所有读写谓词恒带
 *   `RequestContext.getUserId()`——改他人 filter 查不到，统一
 *   USER_FILTER_NOT_FOUND（404，不泄露存在性）；
 * - **保存仅非空校验**：name 非空 + filter 含非空 root（JSON 树检查，轻量）；
 *   不做编译校验（字段/选项可能在保存后被删，搜索时才 fail）。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Tag(name = "🗂️ 保存筛选", description = "用户保存的成员目录筛选条件（按所有者隔离）")
@RestController
class UserFilterController(
    private val repository: UserFilterRepository,
    private val objectMapper: tools.jackson.databind.ObjectMapper,
    private val validator: jakarta.validation.Validator
) : BaseController() {

    // Jackson 3（tools.jackson，与 Spring Boot 4 消息转换器同款）+ kotlin 模块
    private val mapper = JsonMapper.builder().findAndAddModules().build()

    // ============================ CRUD ============================

    @Operation(summary = "创建保存的筛选", description = "owner 恒为会话用户；仅校验 name 非空 + filter 含非空 root（空组 41403），不做编译校验")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping("/admv1/user-filters")
    fun create(@Valid @RequestBody req: CreateUserFilterReq): UserFilterResp {
        val (tenantId, spaceId) = scope()
        val ownerUserId = requireOwner()
        requireRoot(req.filter)

        val entity = UserFilterEntity(
            tenantId = tenantId,
            spaceId = spaceId,
            ownerUserId = ownerUserId,
            name = req.name,
            filterJson = req.filter?.let(mapper::writeValueAsString),
            createdBy = ownerUserId,
            updatedBy = ownerUserId
        )
        repository.insert(entity)
        return entity.toResp()
    }

    @Operation(
        summary = "分页查询我的筛选",
        description = "仅返回会话用户本人保存的筛选。标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
            "pageNum/pageSize 为兼容旧参数，与标准参数合并而非互斥；默认 created_at desc"
    )
    @GetMapping("/admv1/user-filters")
    fun page(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @RequestParam(defaultValue = "1") pageNum: Long,
        @RequestParam(defaultValue = "20") pageSize: Long
    ): PageResult<UserFilterResp> {
        val (tenantId, spaceId) = scope()
        val ownerUserId = requireOwner()
        val extra = listOfNotNull(
            UserFilterRsqlFilterAdapter.parse(filter),
            UserFilterRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }
        return repository.pageByOwnerFilter(
            tenantId = tenantId,
            spaceId = spaceId,
            ownerUserId = ownerUserId,
            extraCondition = extra,
            orderBy = UserFilterRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: pageNum),
            pageSize = PageRequests.clampSize(size ?: pageSize)
        ).map { it.toResp() }
    }

    @Operation(summary = "筛选详情（uuid 寻址，仅本人可见）")
    @GetMapping("/admv1/user-filters/{uuid}")
    fun getByUuid(@PathVariable uuid: String): UserFilterResp {
        val (tenantId, spaceId) = scope()
        val ownerUserId = requireOwner()
        return repository.findByUuid(tenantId, spaceId, ownerUserId, uuid)?.toResp()
            ?: throwError(ErrorCodeEnum.USER_FILTER_NOT_FOUND)
    }

    @Operation(summary = "更新筛选（patch 语义：仅 name / filter，null 不修改；owner 与空间不可变更）")
    @PatchMapping("/admv1/user-filters/{uuid}")
    fun update(@PathVariable uuid: String, @RequestBody patch: tools.jackson.databind.JsonNode): UserFilterResp {
        val (tenantId, spaceId) = scope()
        val ownerUserId = requireOwner()
        val req = objectMapper.convertValue(patch, UpdateUserFilterReq::class.java)
        val violations = validator.validate(req)
        throwError(
            should = violations.isNotEmpty(),
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "PATCH 请求体校验失败: " + violations.joinToString("; ") { "${it.propertyPath}: ${it.message}" }
        )
        // merge-patch 三态：本资源 name/filterJson 均为必填业务字段，无可置空字段——显式 null → 400
        val explicitNulls = tech.zhenbei.unilibs.common.util.json.MergePatches.explicitNullFields(patch)
        throwError(
            should = explicitNulls.isNotEmpty(),
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "本资源无可置空字段，PATCH 显式 null 不支持: $explicitNulls"
        )
        val entity = repository.findByUuid(tenantId, spaceId, ownerUserId, uuid)
            ?: throwError(ErrorCodeEnum.USER_FILTER_NOT_FOUND)

        req.name?.let {
            throwError(should = it.isBlank(), errorCode = ErrorCodeEnum.VALIDATION_ERROR, "筛选名称不能为空")
            entity.name = it
        }
        req.filter?.let {
            requireRoot(it)
            entity.filterJson = mapper.writeValueAsString(it)
        }
        entity.updatedBy = ownerUserId
        repository.update(entity)
        return entity.toResp()
    }

    @Operation(summary = "删除筛选（软删，仅本人）")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/admv1/user-filters/{uuid}")
    fun delete(@PathVariable uuid: String) {
        val (tenantId, spaceId) = scope()
        val ownerUserId = requireOwner()
        val entity = repository.findByUuid(tenantId, spaceId, ownerUserId, uuid)
            ?: throwError(ErrorCodeEnum.USER_FILTER_NOT_FOUND)
        val id = entity.id ?: throwError(ErrorCodeEnum.USER_FILTER_NOT_FOUND)
        repository.softDelete(id, ownerUserId, ownerUserId)
    }

    // ============================ 上下文与校验 ============================

    /**
     * 租户/空间上下文绑定：与 AttributeController 同一约定——
     * tenant 必须在上下文中（SpaceContextFilter），space 缺失即拒绝。
     */
    private fun scope(): Pair<Long, Long> {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.getSpaceId()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "缺少空间上下文")
        return tenantId to spaceId
    }

    /**
     * owner 恒取会话用户：保存筛选是个人资源，缺用户上下文即认证失败。
     */
    private fun requireOwner(): Long {
        return RequestContext.getUserId()
            ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "缺少用户上下文")
    }

    /**
     * 保存仅非空校验（轻量 JSON 树检查，不做编译校验）：
     * - filter 必须含 root 组且为对象节点（缺失/非对象 → VALIDATION_ERROR，请求结构不对）；
     * - root 必须是非空对象（空组在搜索编译期本就 41409，保存时空 root 无意义 →
     *   41403 ATTRIBUTE_VALUE_INVALID）；
     * - 字段/选项合法性在搜索时才校验（保存后字段可能被删）。
     */
    private fun requireRoot(filter: JsonNode?) {
        val root = filter?.get("root")
        throwError(
            should = root == null || !root.isObject,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "筛选条件必须包含 root 组"
        )
        throwError(
            should = (root?.size() ?: 0) == 0,
            errorCode = ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID,
            "筛选条件 root 不能为空组"
        )
    }

    private fun UserFilterEntity.toResp(): UserFilterResp = UserFilterResp(
        uuid = uuid,
        name = name,
        filter = filterJson?.let { mapper.readValue(it, JsonNode::class.java) },
        createdAt = createdAt,
        updatedAt = updatedAt
    )
}

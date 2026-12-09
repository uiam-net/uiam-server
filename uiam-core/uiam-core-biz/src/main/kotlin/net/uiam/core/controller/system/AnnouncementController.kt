package net.uiam.core.controller.system

import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.controller.BaseController
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.AnnouncementEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.AnnouncementRepository
import net.uiam.core.search.AnnouncementRsqlFilterAdapter
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import java.time.OffsetDateTime

/**
 * 通知公告 / 站内信管理 Controller
 *
 * 路由：
 * - /admv1/announcements —— 租户管理员：CRUD、发布、撤回
 * - /v1/announcements —— 普通用户：列表、详情、标记已读、未读数
 *
 * @author UIAM Team
 */
@Tag(name = "📢 通知公告/站内信", description = "公告管理与站内信阅读")
@RestController
class AnnouncementController(
    private val repository: AnnouncementRepository
) : BaseController() {

    // ============================ 管理端 ============================

    @Operation(summary = "分页查询公告（管理）", description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
        "pageNum/pageSize/status/category/keyword 为兼容旧参数，与标准参数合并而非互斥")
    @GetMapping("/admv1/announcements")
    fun page(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @RequestParam(defaultValue = "1") pageNum: Long,
        @RequestParam(defaultValue = "20") pageSize: Long,
        @RequestParam(required = false) status: Int?,
        @RequestParam(required = false) category: String?,
        @RequestParam(required = false) keyword: String?
    ): PageResult<AnnouncementResp> {
        val (tenantId, spaceId) = adminScope()
        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                status?.let { "status==$it" },
                category?.takeIf { it.isNotBlank() }?.let { "category==$it" }
            )
        )
        val extra = listOfNotNull(
            AnnouncementRsqlFilterAdapter.parse(effectiveFilter),
            AnnouncementRsqlFilterAdapter.keyword(q ?: keyword)
        ).reduceOrNull { acc, next -> acc.and(next) }
        return repository.pageAnnouncementsByFilter(
            tenantId = tenantId,
            spaceId = spaceId,
            extraCondition = extra,
            orderBy = AnnouncementRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: pageNum),
            pageSize = PageRequests.clampSize(size ?: pageSize)
        ).map(AnnouncementEntity::toResp)
    }

    @Operation(summary = "公告详情（管理）")
    @GetMapping("/admv1/announcements/{id}")
    fun adminGet(@PathVariable id: String): AnnouncementResp = repository.findByUuid(id)?.toResp()
        ?: throwError(ErrorCodeEnum.ANNOUNCEMENT_NOT_FOUND)

    @Operation(summary = "创建公告（草稿）")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping("/admv1/announcements")
    @RequiresPermission(value = ["tenant:announcement:create"])
    fun create(@RequestBody req: SaveAnnouncementReq): AnnouncementResp {
        val (tenantId, spaceId) = adminScope()
        val entity = AnnouncementEntity(
            tenantId = tenantId,
            spaceId = spaceId,
            title = req.title,
            content = req.content,
            summary = req.summary,
            category = req.category,
            level = req.level,
            targetType = req.targetType,
            targetIds = req.targetIds,
            senderId = RequestContext.getUserId(),
            senderName = RequestContext.getUsername(),
            expireAt = req.expireAt,
            pinned = if (req.pinned) 1 else 0,
            status = 0, // 草稿
            createdBy = RequestContext.getUserId()?.toString(),
            updatedBy = RequestContext.getUserId()?.toString()
        )
        repository.insert(entity)
        return entity.toResp()
    }

    @Operation(summary = "更新公告（仅草稿可改）")
    @PutMapping("/admv1/announcements/{id}")
    @RequiresPermission(value = ["tenant:announcement:update"])
    fun update(@PathVariable id: String, @RequestBody req: SaveAnnouncementReq): AnnouncementResp {
        val entity = repository.findByUuid(id) ?: throwError(ErrorCodeEnum.ANNOUNCEMENT_NOT_FOUND)
        // 已发布公告不允许修改正文，避免与已读状态错位
        if (entity.status == 1) {
            throwError(ErrorCodeEnum.ANNOUNCEMENT_ALREADY_PUBLISHED)
        }
        entity.apply {
            title = req.title; content = req.content; summary = req.summary
            category = req.category; level = req.level; targetType = req.targetType
            targetIds = req.targetIds; expireAt = req.expireAt
            pinned = if (req.pinned) 1 else 0
            updatedBy = RequestContext.getUserId()?.toString()
        }
        repository.update(entity)
        return entity.toResp()
    }

    @Operation(summary = "发布公告")
    @PostMapping("/admv1/announcements/{id}/publish")
    @RequiresPermission(value = ["tenant:announcement:publish"])
    fun publish(@PathVariable id: String): AnnouncementResp {
        val entity = repository.findByUuid(id) ?: throwError(ErrorCodeEnum.ANNOUNCEMENT_NOT_FOUND)
        entity.status = 1
        entity.publishAt = OffsetDateTime.now()
        entity.updatedBy = RequestContext.getUserId()?.toString()
        repository.update(entity)
        return entity.toResp()
    }

    @Operation(summary = "撤回公告")
    @PostMapping("/admv1/announcements/{id}/withdraw")
    @RequiresPermission(value = ["tenant:announcement:withdraw"])
    fun withdraw(@PathVariable id: String): AnnouncementResp {
        val entity = repository.findByUuid(id) ?: throwError(ErrorCodeEnum.ANNOUNCEMENT_NOT_FOUND)
        entity.status = 2
        entity.updatedBy = RequestContext.getUserId()?.toString()
        repository.update(entity)
        return entity.toResp()
    }

    @Operation(summary = "删除公告")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/admv1/announcements/{id}")
    @RequiresPermission(value = ["tenant:announcement:delete"])
    fun delete(@PathVariable id: String) {
        val entity = repository.findByUuid(id) ?: throwError(ErrorCodeEnum.ANNOUNCEMENT_NOT_FOUND)
        repository.softDelete(entity.id!!, RequestContext.getUserId()?.toString())
    }

    @Operation(summary = "置顶/取消置顶")
    @PostMapping("/admv1/announcements/{id}/pin")
    @RequiresPermission(value = ["tenant:announcement:pin"])
    fun pin(@PathVariable id: String, @RequestParam pinned: Boolean): AnnouncementResp {
        val entity = repository.findByUuid(id) ?: throwError(ErrorCodeEnum.ANNOUNCEMENT_NOT_FOUND)
        entity.pinned = if (pinned) 1 else 0
        entity.updatedBy = RequestContext.getUserId()?.toString()
        repository.update(entity)
        return entity.toResp()
    }

    // ============================ 用户端 ============================

    @Operation(summary = "用户-公告列表（已发布）")
    @GetMapping("/v1/announcements")
    fun userList(
        @RequestParam(required = false) category: String?,
        @RequestParam(defaultValue = "10") limit: Int
    ): PageResult<AnnouncementResp> {
        val (tenantId, spaceId) = userScope()
        val userId = RequestContext.getUserId() ?: return emptyList<AnnouncementResp>().toPageAll()
        return repository.listVisibleForUser(tenantId, spaceId, userId, category, includeExpired = false, limit = limit)
            .map(AnnouncementEntity::toResp)
            .toPageAll()
    }

    @Operation(summary = "用户-公告详情（自动标记已读）")
    @GetMapping("/v1/announcements/{id}")
    fun userGet(@PathVariable id: String): AnnouncementResp {
        val entity = repository.findByUuid(id) ?: throwError(ErrorCodeEnum.ANNOUNCEMENT_NOT_FOUND)
        val (tenantId, spaceId) = userScope()
        val userId = RequestContext.getUserId()
        if (userId != null && entity.status == 1) {
            val internalId = entity.id!!
            val firstRead = repository.markRead(internalId, tenantId, spaceId, userId)
            if (firstRead) repository.incrementReadCount(internalId)
        }
        return entity.toResp()
    }

    @Operation(summary = "用户-确认公告")
    @PostMapping("/v1/announcements/{id}/ack")
    fun ack(@PathVariable id: String): Map<String, Any> {
        val entity = repository.findByUuid(id) ?: throwError(ErrorCodeEnum.ANNOUNCEMENT_NOT_FOUND)
        val userId = RequestContext.requireUserId()
        repository.ackRead(entity.id!!, userId)
        return mapOf("success" to true)
    }

    @Operation(summary = "用户-未读公告数")
    @GetMapping("/v1/announcements/unread/count")
    fun unreadCount(): Map<String, Int> {
        val userId = RequestContext.getUserId() ?: return mapOf("count" to 0)
        val (tenantId, spaceId) = userScope()
        return mapOf("count" to repository.countUnread(tenantId, spaceId, userId))
    }

    // ============================ Scope helpers ============================

    private fun adminScope(): Pair<Long, Long> {
        return if (RequestContext.isSystemTenant()) {
            0L to 0L
        } else {
            (RequestContext.getTenantId() ?: 0L) to (RequestContext.getSpaceId() ?: 0L)
        }
    }

    private fun userScope(): Pair<Long, Long> =
        (RequestContext.getTenantId() ?: 0L) to (RequestContext.getSpaceId() ?: 0L)
}

// ============================ DTOs ============================

data class SaveAnnouncementReq(
    val title: String,
    val content: String?,
    val summary: String? = null,
    val category: String = "system",
    val level: String = "info",
    val targetType: String = "all",
    /** target_type != all 时必填（JSON 数组字符串） */
    val targetIds: String? = null,
    val expireAt: OffsetDateTime? = null,
    val pinned: Boolean = false
)

data class AnnouncementResp(
    /** 公告 uuid（对外唯一标识） */
    val id: String,
    val title: String?,
    val content: String?,
    val summary: String?,
    val category: String,
    val level: String,
    val targetType: String,
    val targetIds: String?,
    val senderName: String?,
    val publishAt: OffsetDateTime?,
    val expireAt: OffsetDateTime?,
    val pinned: Int,
    val readCount: Int,
    val status: Int,
    val updatedAt: OffsetDateTime?
)

fun AnnouncementEntity.toResp(): AnnouncementResp = AnnouncementResp(
    id = uuid!!,
    title = title,
    content = content,
    summary = summary,
    category = category,
    level = level,
    targetType = targetType,
    targetIds = targetIds,
    senderName = senderName,
    publishAt = publishAt,
    expireAt = expireAt,
    pinned = pinned,
    readCount = readCount,
    status = status,
    updatedAt = updatedAt
)

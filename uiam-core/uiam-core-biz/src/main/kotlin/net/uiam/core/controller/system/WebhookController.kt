package net.uiam.core.controller.system

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.controller.BaseController
import net.uiam.core.domain.entity.WebhookDeliveryEntity
import net.uiam.core.domain.entity.WebhookEntity
import net.uiam.core.search.WebhookDeliveryRsqlFilterAdapter
import net.uiam.core.search.WebhookRsqlFilterAdapter
import net.uiam.core.service.impl.SaveWebhookReq
import net.uiam.core.service.impl.WebhookServiceImpl
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import java.time.OffsetDateTime

/**
 * Webhook 事件订阅管理 Controller
 *
 * @author UIAM Team
 */
@Tag(name = "🔌 Webhook 事件订阅", description = "Webhook 订阅、投递记录与事件触发")
@RestController
class WebhookController(
    private val service: WebhookServiceImpl
) : BaseController() {

    @Operation(summary = "分页查询订阅", description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
        "pageNum/pageSize/status/keyword 为兼容旧参数，与标准参数合并而非互斥")
    @GetMapping("/sysv1/webhooks", "/admv1/webhooks")
    fun page(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @RequestParam(defaultValue = "1") pageNum: Long,
        @RequestParam(defaultValue = "20") pageSize: Long,
        @RequestParam(required = false) status: Int?,
        @RequestParam(required = false) keyword: String?
    ): PageResult<WebhookResp> {
        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                status?.let { "status==$it" }
            )
        )
        val extra = listOfNotNull(
            WebhookRsqlFilterAdapter.parse(effectiveFilter),
            WebhookRsqlFilterAdapter.keyword(q ?: keyword)
        ).reduceOrNull { acc, next -> acc.and(next) }
        return service.pageByFilter(
            extraCondition = extra,
            orderBy = WebhookRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: pageNum),
            pageSize = PageRequests.clampSize(size ?: pageSize)
        ).map(WebhookEntity::toResp)
    }

    @Operation(summary = "订阅详情")
    @GetMapping("/sysv1/webhooks/{id}", "/admv1/webhooks/{id}")
    fun getById(@PathVariable id: String): WebhookResp = service.getByUuid(id).toResp()

    @Operation(summary = "创建订阅")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping("/sysv1/webhooks", "/admv1/webhooks")
    @RequiresPermission(value = ["system:webhook:create", "tenant:webhook:create"])
    fun create(@RequestBody req: SaveWebhookReq): WebhookResp = service.create(req).toResp()

    @Operation(summary = "更新订阅")
    @PutMapping("/sysv1/webhooks/{id}", "/admv1/webhooks/{id}")
    @RequiresPermission(value = ["system:webhook:update", "tenant:webhook:update"])
    fun update(@PathVariable id: String, @RequestBody req: SaveWebhookReq): WebhookResp =
        service.update(requireInternalId(id), req).toResp()

    @Operation(summary = "删除订阅")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/sysv1/webhooks/{id}", "/admv1/webhooks/{id}")
    @RequiresPermission(value = ["system:webhook:delete", "tenant:webhook:delete"])
    fun delete(@PathVariable id: String) {
        service.delete(requireInternalId(id))
    }

    @Operation(summary = "启用/禁用订阅")
    @PostMapping("/sysv1/webhooks/{id}/toggle", "/admv1/webhooks/{id}/toggle")
    @RequiresPermission(value = ["system:webhook:toggle", "tenant:webhook:toggle"])
    fun toggle(@PathVariable id: String, @RequestParam enabled: Boolean): WebhookResp =
        service.toggle(requireInternalId(id), enabled).toResp()

    @Operation(summary = "投递记录", description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
        "pageNum/pageSize/status 为兼容旧参数，与标准参数合并而非互斥。webhook id 为路径基线，不是 filter selector")
    @GetMapping("/sysv1/webhooks/{id}/deliveries", "/admv1/webhooks/{id}/deliveries")
    fun deliveries(
        @PathVariable id: String,
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @RequestParam(defaultValue = "1") pageNum: Long,
        @RequestParam(defaultValue = "20") pageSize: Long,
        @RequestParam(required = false) status: String?
    ): PageResult<WebhookDeliveryResp> {
        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                status?.takeIf { it.isNotBlank() }?.let { "status==$it" }
            )
        )
        val extra = listOfNotNull(
            WebhookDeliveryRsqlFilterAdapter.parse(effectiveFilter),
            WebhookDeliveryRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }
        return service.pageDeliveriesByFilter(
            webhookId = requireInternalId(id),
            extraCondition = extra,
            orderBy = WebhookDeliveryRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: pageNum),
            pageSize = PageRequests.clampSize(size ?: pageSize)
        ).map(WebhookDeliveryEntity::toResp)
    }

    @Operation(summary = "手动触发事件（测试）")
    @PostMapping("/sysv1/webhooks/test", "/admv1/webhooks/test")
    @RequiresPermission(value = ["system:webhook:test", "tenant:webhook:test"])
    fun testPublish(@RequestParam event: String, @RequestBody payload: Map<String, Any?>): Map<String, Any> {
        service.publishEvent(event, payload)
        return mapOf("success" to true, "event" to event)
    }

    private fun requireInternalId(uuid: String): Long =
        service.getByUuid(uuid).id ?: throw IllegalStateException("Webhook 内部ID缺失: $uuid")
}

data class WebhookResp(
    /** 订阅 uuid（对外唯一标识） */
    val id: String,
    val name: String?,
    val url: String?,
    val events: String?,
    val hasSecret: Boolean,
    val headers: String?,
    val contentType: String,
    val timeoutMs: Int,
    val maxRetries: Int,
    val lastTriggeredAt: OffsetDateTime?,
    val lastSuccessAt: OffsetDateTime?,
    val status: Int,
    val updatedAt: OffsetDateTime?
)

data class WebhookDeliveryResp(
    /** 投递记录 uuid（对外唯一标识；所属订阅由路径给出） */
    val id: String,
    val event: String?,
    val eventId: String?,
    val attempt: Int,
    val status: String,
    val httpStatus: Int?,
    val responseBody: String?,
    val errorMessage: String?,
    val durationMs: Int?,
    val nextRetryAt: OffsetDateTime?,
    val createdAt: OffsetDateTime?
)

fun WebhookEntity.toResp(): WebhookResp = WebhookResp(
    id = uuid!!,
    name = name, url = url, events = events,
    hasSecret = !secret.isNullOrEmpty(),
    headers = headers, contentType = contentType, timeoutMs = timeoutMs, maxRetries = maxRetries,
    lastTriggeredAt = lastTriggeredAt, lastSuccessAt = lastSuccessAt, status = status, updatedAt = updatedAt
)

fun WebhookDeliveryEntity.toResp(): WebhookDeliveryResp = WebhookDeliveryResp(
    id = uuid!!,
    event = event, eventId = eventId,
    attempt = attempt, status = status, httpStatus = httpStatus,
    responseBody = responseBody, errorMessage = errorMessage, durationMs = durationMs,
    nextRetryAt = nextRetryAt, createdAt = createdAt
)

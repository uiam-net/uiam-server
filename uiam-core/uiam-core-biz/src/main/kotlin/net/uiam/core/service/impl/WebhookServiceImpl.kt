package net.uiam.core.service.impl

import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import org.jooq.Condition
import org.jooq.SortField
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.MediaType
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import org.springframework.web.client.RestClient
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.WebhookDeliveryEntity
import net.uiam.core.domain.entity.WebhookEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.WebhookRepository
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.encrypt.DigestUtils
import java.time.Duration
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Webhook 事件订阅 Service（含投递器）
 *
 * 投递特性：
 * - HMAC-SHA256 签名（X-Webhook-Signature: sha256=<hex>），密钥来自订阅配置
 * - 事件去重（基于 event_id 幂等）
 * - 同步投递 + 失败记录（重试由后台任务或手动触发，本类提供 recordDelivery）
 *
 * @author UIAM Team
 */
@Service
open class WebhookServiceImpl @Autowired constructor(
    private val repository: WebhookRepository
) {

    private val logger = LoggerFactory.getLogger(WebhookServiceImpl::class.java)
    private val objectMapper: ObjectMapper = JsonMapper.builder().findAndAddModules().build()
    private val restClientCache = ConcurrentHashMap<Int, RestClient>()

    // ================================ CRUD ================================

    @Transactional
    open fun create(req: SaveWebhookReq): WebhookEntity {
        val (tenantId, spaceId) = currentScope()
        validateEvents(req.events)
        val entity = WebhookEntity(
            tenantId = tenantId, spaceId = spaceId,
            name = req.name, url = req.url, events = objectMapper.writeValueAsString(req.events),
            secret = req.secret, headers = req.headers?.let { objectMapper.writeValueAsString(it) },
            contentType = req.contentType ?: "application/json",
            timeoutMs = req.timeoutMs ?: 5000,
            maxRetries = req.maxRetries ?: 3,
            status = if (req.enabled) 1 else 0,
            createdBy = RequestContext.getUserId()?.toString(),
            updatedBy = RequestContext.getUserId()?.toString()
        )
        repository.insert(entity)
        return entity
    }

    @Transactional
    open fun update(id: Long, req: SaveWebhookReq): WebhookEntity {
        val entity = getById(id)
        validateEvents(req.events)
        entity.name = req.name
        entity.url = req.url
        entity.events = objectMapper.writeValueAsString(req.events)
        req.secret?.let { entity.secret = it }
        entity.headers = req.headers?.let { objectMapper.writeValueAsString(it) }
        req.contentType?.let { entity.contentType = it }
        req.timeoutMs?.let { entity.timeoutMs = it }
        req.maxRetries?.let { entity.maxRetries = it }
        entity.status = if (req.enabled) 1 else 0
        entity.updatedBy = RequestContext.getUserId()?.toString()
        repository.update(entity)
        return entity
    }

    @Transactional
    open fun delete(id: Long) {
        getById(id)
        repository.softDelete(id, RequestContext.getUserId()?.toString())
    }

    @Transactional
    open fun toggle(id: Long, enabled: Boolean): WebhookEntity {
        val entity = getById(id)
        entity.status = if (enabled) 1 else 0
        entity.updatedBy = RequestContext.getUserId()?.toString()
        repository.update(entity)
        return entity
    }

    open fun getById(id: Long): WebhookEntity =
        repository.findById(id) ?: throwError(ErrorCodeEnum.WEBHOOK_NOT_FOUND)

    open fun getByUuid(uuid: String): WebhookEntity =
        repository.findByUuid(uuid) ?: throwError(ErrorCodeEnum.WEBHOOK_NOT_FOUND)

    /** 订阅列表（统一查询标准入口）：作用域在 service 解析，基线谓词在仓储层强制追加。 */
    open fun pageByFilter(
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<WebhookEntity> {
        val (tenantId, spaceId) = currentScope()
        return repository.pageWebhooksByFilter(tenantId, spaceId, extraCondition, orderBy, pageNum, pageSize)
    }

    /** 投递记录列表（统一查询标准入口）：webhook id 路径参数是基线，谓词在仓储层强制追加。 */
    open fun pageDeliveriesByFilter(
        webhookId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<WebhookDeliveryEntity> =
        repository.pageDeliveriesByFilter(webhookId, extraCondition, orderBy, pageNum, pageSize)

    // ================================ 事件分发 ================================

    /**
     * 发布事件：向当前作用域下订阅了该事件的全部活跃 webhook 同步投递。
     * 投递失败不会抛出（事件分发与业务解耦），仅记录到 delivery 表。
     */
    open fun publishEvent(event: String, payload: Map<String, Any?>) {
        val (tenantId, spaceId) = currentScope()
        publishEvent(event, tenantId, spaceId, payload)
    }

    /**
     * 发布事件（显式 scope 重载）。
     *
     * 用于 `@TransactionalEventListener(AFTER_COMMIT)` 等异步消费场景：
     * 消费线程已脱离原业务线程的 ThreadLocal，无法从 `RequestContext` 拿 tenantId/spaceId，
     * 因此必须由调用方从事件 payload 中显式传入 scope。
     *
     * 与无参 scope 重载行为一致：向指定 scope 下订阅了该事件的活跃 webhook 同步投递，
     * 失败不抛出，仅记录到 delivery 表。
     */
    open fun publishEvent(event: String, tenantId: Long, spaceId: Long, payload: Map<String, Any?>) {
        val eventId = UUID.randomUUID().toString()
        val payloadJson = objectMapper.writeValueAsString(payload)
        val subscribers = repository.findActiveByEvent(tenantId, spaceId, event)
        for (webhook in subscribers) {
            deliver(webhook, event, eventId, payloadJson)
        }
    }

    /**
     * 单次投递（含签名）。成功返回 true。
     */
    open fun deliver(webhook: WebhookEntity, event: String, eventId: String, payloadJson: String): Boolean {
        val start = System.currentTimeMillis()
        var httpStatus: Int? = null
        var responseBody: String? = null
        var errorMessage: String? = null
        var success = false
        try {
            val targetUrl = webhook.url ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "Webhook url 未配置")
            val restClient = restClientCache.computeIfAbsent(webhook.timeoutMs) { buildRestClient(it) }
            val response = restClient.method(HttpMethod.POST)
                .uri(targetUrl)
                .headers { headers ->
                    headers.contentType = MediaType.parseMediaType(webhook.contentType)
                    headers.set("X-Webhook-Event", event)
                    headers.set("X-Webhook-Id", eventId)
                    webhook.secret?.takeIf { it.isNotEmpty() }?.let { secret ->
                        headers.set("X-Webhook-Signature", "sha256=" + DigestUtils.hmacSha256Hex(payloadJson, secret))
                    }
                }
                .body(payloadJson)
                .retrieve()
                .toEntity(String::class.java)
            httpStatus = response.statusCode.value()
            responseBody = response.body?.take(2000)
            success = httpStatus in 200..299
        } catch (e: Exception) {
            errorMessage = e.message?.take(1000)
            logger.warn("Webhook 投递失败 webhookId={} url={} err={}", webhook.id, webhook.url, errorMessage)
        }
        val durationMs = (System.currentTimeMillis() - start).toInt()
        val delivery = WebhookDeliveryEntity(
            tenantId = webhook.tenantId,
            webhookId = webhook.id,
            event = event,
            eventId = eventId,
            payload = payloadJson,
            attempt = 1,
            status = if (success) "success" else "failed",
            httpStatus = httpStatus,
            responseBody = responseBody,
            errorMessage = errorMessage,
            durationMs = durationMs
        )
        repository.insertDelivery(delivery)
        repository.markTriggered(webhook.id!!, success)
        return success
    }

    // ================================ Helpers ================================

    /** internal：同模块单测需直连调用校验事件名规则，不作为对外 API。 */
    internal fun validateEvents(events: List<String>) {
        throwError(events.isEmpty(), ErrorCodeEnum.VALIDATION_ERROR, "events 不能为空")
        events.forEach { e ->
            throwError(!e.matches(Regex("^[a-z][a-z0-9_-]*(\\.[a-z][a-z0-9_-]*)*$")),
                ErrorCodeEnum.VALIDATION_ERROR, "事件格式非法: $e（应为 a.b.c 小写）")
        }
    }

    private fun buildRestClient(timeoutMs: Int): RestClient {
        val factory = org.springframework.http.client.SimpleClientHttpRequestFactory().apply {
            setConnectTimeout(Duration.ofMillis(timeoutMs.toLong().coerceAtLeast(1000)))
            setReadTimeout(Duration.ofMillis(timeoutMs.toLong().coerceAtLeast(1000)))
        }
        return RestClient.builder().requestFactory(factory).build()
    }

    private fun currentScope(): Pair<Long, Long> =
        if (RequestContext.isSystemTenant()) 0L to 0L
        else (RequestContext.getTenantId() ?: 0L) to (RequestContext.getSpaceId() ?: 0L)
}

data class SaveWebhookReq(
    val name: String,
    val url: String,
    val events: List<String>,
    val secret: String? = null,
    val headers: Map<String, String>? = null,
    val contentType: String? = null,
    val timeoutMs: Int? = null,
    val maxRetries: Int? = null,
    val enabled: Boolean = true
)

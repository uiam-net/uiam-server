package net.uiam.core.controller.system

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.controller.BaseController
import net.uiam.core.domain.entity.NotifyTemplateEntity
import net.uiam.core.search.NotifyTemplateRsqlFilterAdapter
import net.uiam.core.service.impl.NotifyTemplateServiceImpl
import net.uiam.core.service.impl.SaveNotifyTemplateReq
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import java.time.OffsetDateTime

/**
 * 通知模板管理 Controller
 *
 * @author UIAM Team
 */
@Tag(name = "📨 通知模板", description = "邮件/短信/站内信模板管理与渲染")
@RestController
class NotifyTemplateController(
    private val service: NotifyTemplateServiceImpl
) : BaseController() {

    @Operation(summary = "分页查询模板", description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
        "pageNum/pageSize/channel/keyword/status 为兼容旧参数，与标准参数合并而非互斥")
    @GetMapping("/sysv1/notify-templates", "/admv1/notify-templates")
    fun page(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @RequestParam(defaultValue = "1") pageNum: Long,
        @RequestParam(defaultValue = "20") pageSize: Long,
        @RequestParam(required = false) channel: String?,
        @RequestParam(required = false) keyword: String?,
        @RequestParam(required = false) status: Int?
    ): PageResult<NotifyTemplateResp> {
        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                channel?.takeIf { it.isNotBlank() }?.let { "channel==$it" },
                status?.let { "status==$it" }
            )
        )
        val extra = listOfNotNull(
            NotifyTemplateRsqlFilterAdapter.parse(effectiveFilter),
            NotifyTemplateRsqlFilterAdapter.keyword(q ?: keyword)
        ).reduceOrNull { acc, next -> acc.and(next) }
        return service.pageByFilter(
            extraCondition = extra,
            orderBy = NotifyTemplateRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: pageNum),
            pageSize = PageRequests.clampSize(size ?: pageSize)
        ).map(NotifyTemplateEntity::toResp)
    }

    @Operation(summary = "模板详情")
    @GetMapping("/sysv1/notify-templates/{id}", "/admv1/notify-templates/{id}")
    fun getById(@PathVariable id: String): NotifyTemplateResp = service.getByUuid(id).toResp()

    @Operation(summary = "创建模板")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping("/sysv1/notify-templates", "/admv1/notify-templates")
    @RequiresPermission(value = ["system:notify_template:create", "tenant:notify_template:create"])
    fun create(@RequestBody req: SaveNotifyTemplateReq): NotifyTemplateResp = service.create(req).toResp()

    @Operation(summary = "更新模板")
    @PutMapping("/sysv1/notify-templates/{id}", "/admv1/notify-templates/{id}")
    @RequiresPermission(value = ["system:notify_template:update", "tenant:notify_template:update"])
    fun update(@PathVariable id: String, @RequestBody req: SaveNotifyTemplateReq): NotifyTemplateResp =
        service.update(requireInternalId(id), req).toResp()

    @Operation(summary = "删除模板")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/sysv1/notify-templates/{id}", "/admv1/notify-templates/{id}")
    @RequiresPermission(value = ["system:notify_template:delete", "tenant:notify_template:delete"])
    fun delete(@PathVariable id: String) {
        service.delete(requireInternalId(id))
    }

    private fun requireInternalId(uuid: String): Long =
        service.getByUuid(uuid).id ?: throw IllegalStateException("模板内部ID缺失: $uuid")

    @Operation(summary = "预览渲染模板")
    @PostMapping("/sysv1/notify-templates/render", "/admv1/notify-templates/render")
    @RequiresPermission(value = ["system:notify_template:render", "tenant:notify_template:render"])
    fun render(@RequestParam code: String, @RequestBody variables: Map<String, Any?>): Map<String, Any?> {
        val rendered = service.render(code, variables)
        return mapOf(
            "title" to rendered.title,
            "content" to rendered.content,
            "channel" to rendered.channel,
            "signature" to rendered.signature
        )
    }
}

data class NotifyTemplateResp(
    /** 模板 uuid（对外唯一标识） */
    val id: String,
    val code: String?,
    val name: String?,
    val channel: String,
    val signature: String?,
    val title: String?,
    val content: String?,
    val variables: String?,
    val description: String?,
    val locale: String,
    val status: Int,
    val updatedAt: OffsetDateTime?
)

fun NotifyTemplateEntity.toResp(): NotifyTemplateResp = NotifyTemplateResp(
    id = uuid!!,
    code = code, name = name, channel = channel, signature = signature,
    title = title, content = content, variables = variables, description = description,
    locale = locale, status = status, updatedAt = updatedAt
)

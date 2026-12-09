package net.uiam.core.service.impl

import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.NotifyTemplateEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.NotifyTemplateRepository
import org.jooq.Condition
import org.jooq.SortField
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.util.regex.Pattern

/**
 * 通知模板 Service（含变量渲染）
 *
 * 渲染规则：将 ${var} 占位符替换为 variables 中提供的值；
 * 缺失的变量保留原占位符并打 tag（不抛错），便于调试。
 *
 * @author UIAM Team
 */
@Service
open class NotifyTemplateServiceImpl(
    private val repository: NotifyTemplateRepository
) {

    private val variablePattern: Pattern = Pattern.compile("\\$\\{([a-zA-Z_][a-zA-Z0-9_]*)\\}")

    @Transactional
    open fun create(req: SaveNotifyTemplateReq): NotifyTemplateEntity {
        val (tenantId, spaceId) = currentScope()
        repository.findByCode(tenantId, spaceId, req.code)?.let {
            throwError(ErrorCodeEnum.NOTIFY_TEMPLATE_CODE_DUPLICATED, "模板编码已存在: ${req.code}")
        }
        val entity = NotifyTemplateEntity(
            tenantId = tenantId, spaceId = spaceId,
            code = req.code, name = req.name, channel = req.channel,
            signature = req.signature, title = req.title, content = req.content,
            variables = req.variables, description = req.description, locale = req.locale,
            status = req.status,
            createdBy = RequestContext.getUserId()?.toString(),
            updatedBy = RequestContext.getUserId()?.toString()
        )
        repository.insert(entity)
        return entity
    }

    @Transactional
    open fun update(id: Long, req: SaveNotifyTemplateReq): NotifyTemplateEntity {
        val entity = getById(id)
        // 编码变更需要重查唯一性
        if (entity.code != req.code) {
            val (tenantId, spaceId) = currentScope()
            repository.findByCode(tenantId, spaceId, req.code)?.let {
                throwError(ErrorCodeEnum.NOTIFY_TEMPLATE_CODE_DUPLICATED, "模板编码已存在: ${req.code}")
            }
            entity.code = req.code
        }
        entity.name = req.name
        entity.channel = req.channel
        entity.signature = req.signature
        entity.title = req.title
        entity.content = req.content
        entity.variables = req.variables
        entity.description = req.description
        entity.locale = req.locale
        entity.status = req.status
        entity.updatedBy = RequestContext.getUserId()?.toString()
        repository.update(entity)
        return entity
    }

    @Transactional
    open fun delete(id: Long) {
        getById(id) // ensure exists
        repository.softDelete(id, RequestContext.getUserId()?.toString())
    }

    open fun getById(id: Long): NotifyTemplateEntity =
        repository.findById(id) ?: throwError(ErrorCodeEnum.NOTIFY_TEMPLATE_NOT_FOUND, "模板不存在: $id")

    open fun getByUuid(uuid: String): NotifyTemplateEntity =
        repository.findByUuid(uuid) ?: throwError(ErrorCodeEnum.NOTIFY_TEMPLATE_NOT_FOUND, "模板不存在: $uuid")

    open fun getByCode(code: String): NotifyTemplateEntity? {
        val (tenantId, spaceId) = currentScope()
        return repository.findByCode(tenantId, spaceId, code)
    }

    /** 模板列表（统一查询标准入口）：作用域在 service 解析，基线谓词在仓储层强制追加。 */
    open fun pageByFilter(
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<NotifyTemplateEntity> {
        val (tenantId, spaceId) = currentScope()
        return repository.pageTemplatesByFilter(tenantId, spaceId, extraCondition, orderBy, pageNum, pageSize)
    }

    /**
     * 渲染模板。返回 title 与 content（已替换占位符）。
     * 若找不到模板则抛 [ErrorCodeEnum.NOTIFY_TEMPLATE_NOT_FOUND]。
     */
    open fun render(code: String, variables: Map<String, Any?> = emptyMap()): RenderedTemplate {
        val tmpl = getByCode(code)
            ?: throwError(ErrorCodeEnum.NOTIFY_TEMPLATE_NOT_FOUND, "模板不存在: $code")
        return renderEntity(tmpl, variables)
    }

    /** 对已加载的模板进行渲染 */
    open fun renderEntity(tmpl: NotifyTemplateEntity, variables: Map<String, Any?>): RenderedTemplate {
        return RenderedTemplate(
            title = renderText(tmpl.title, variables),
            content = renderText(tmpl.content, variables),
            channel = tmpl.channel,
            signature = tmpl.signature
        )
    }

    private fun renderText(text: String?, variables: Map<String, Any?>): String? {
        if (text == null) return null
        val matcher = variablePattern.matcher(text)
        val sb = StringBuffer()
        while (matcher.find()) {
            val key = matcher.group(1)
            val value = variables[key]
            // null / 缺失 → 保留 ${key}；其余 → toString()
            val replacement = value?.toString() ?: matcher.group(0)
            matcher.appendReplacement(sb, java.util.regex.Matcher.quoteReplacement(replacement))
        }
        matcher.appendTail(sb)
        return sb.toString()
    }

    private fun currentScope(): Pair<Long, Long> =
        if (RequestContext.isSystemTenant()) 0L to 0L
        else (RequestContext.getTenantId() ?: 0L) to (RequestContext.getSpaceId() ?: 0L)
}

data class SaveNotifyTemplateReq(
    val code: String,
    val name: String,
    val channel: String = "inbox",
    val signature: String? = null,
    val title: String? = null,
    val content: String,
    val variables: String? = null,
    val description: String? = null,
    val locale: String = "zh-CN",
    val status: Int = 1
)

data class RenderedTemplate(
    val title: String?,
    val content: String?,
    val channel: String,
    val signature: String?
)

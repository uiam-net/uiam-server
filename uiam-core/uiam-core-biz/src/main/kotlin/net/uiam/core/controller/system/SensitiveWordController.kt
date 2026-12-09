package net.uiam.core.controller.system

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.controller.BaseController
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.SensitiveWordEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.SensitiveWordRepository
import net.uiam.core.search.SensitiveWordRsqlFilterAdapter
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import java.time.OffsetDateTime

/**
 * 敏感词管理 Controller（CRUD + 内容审查）
 *
 * @author UIAM Team
 */
@Tag(name = "🚫 敏感词过滤", description = "敏感词词库管理与内容审查")
@RestController
class SensitiveWordController(
    private val repository: SensitiveWordRepository
) : BaseController() {

    @Operation(summary = "分页查询敏感词", description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
        "pageNum/pageSize/category/keyword/status 为兼容旧参数，与标准参数合并而非互斥")
    @GetMapping("/sysv1/sensitive-words", "/admv1/sensitive-words")
    fun page(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @RequestParam(defaultValue = "1") pageNum: Long,
        @RequestParam(defaultValue = "20") pageSize: Long,
        @RequestParam(required = false) category: String?,
        @RequestParam(required = false) keyword: String?,
        @RequestParam(required = false) status: Int?
    ): PageResult<SensitiveWordResp> {
        val (tenantId, spaceId) = scope()
        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                category?.takeIf { it.isNotBlank() }?.let { "category==$it" },
                status?.let { "status==$it" }
            )
        )
        val extra = listOfNotNull(
            SensitiveWordRsqlFilterAdapter.parse(effectiveFilter),
            SensitiveWordRsqlFilterAdapter.keyword(q ?: keyword)
        ).reduceOrNull { acc, next -> acc.and(next) }
        return repository.pageSensitiveWordsByFilter(
            tenantId = tenantId,
            spaceId = spaceId,
            extraCondition = extra,
            orderBy = SensitiveWordRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: pageNum),
            pageSize = PageRequests.clampSize(size ?: pageSize)
        ).map(SensitiveWordEntity::toResp)
    }

    @Operation(summary = "敏感词详情")
    @GetMapping("/sysv1/sensitive-words/{id}", "/admv1/sensitive-words/{id}")
    fun getById(@PathVariable id: String): SensitiveWordResp = repository.findByUuid(id)?.toResp()
        ?: throwError(ErrorCodeEnum.SENSITIVE_WORD_NOT_FOUND)

    @Operation(summary = "创建敏感词")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping("/sysv1/sensitive-words", "/admv1/sensitive-words")
    @RequiresPermission(value = ["system:sensitive_word:create", "tenant:sensitive_word:create"])
    fun create(@RequestBody req: SaveSensitiveWordReq): SensitiveWordResp {
        val (tenantId, spaceId) = scope()
        repository.findByWord(tenantId, spaceId, req.word)?.let {
            throwError(ErrorCodeEnum.SENSITIVE_WORD_DUPLICATED)
        }
        val entity = SensitiveWordEntity(
            tenantId = tenantId, spaceId = spaceId,
            name = req.name, word = req.word,
            category = req.category, action = req.action, replacement = req.replacement,
            description = req.description,
            createdBy = RequestContext.getUserId()?.toString(),
            updatedBy = RequestContext.getUserId()?.toString()
        )
        repository.insert(entity)
        return entity.toResp()
    }

    @Operation(summary = "更新敏感词")
    @PutMapping("/sysv1/sensitive-words/{id}", "/admv1/sensitive-words/{id}")
    @RequiresPermission(value = ["system:sensitive_word:update", "tenant:sensitive_word:update"])
    fun update(@PathVariable id: String, @RequestBody req: SaveSensitiveWordReq): SensitiveWordResp {
        val entity = repository.findByUuid(id) ?: throwError(ErrorCodeEnum.SENSITIVE_WORD_NOT_FOUND)
        if (entity.word != req.word) {
            val (tenantId, spaceId) = scope()
            repository.findByWord(tenantId, spaceId, req.word)?.let {
                throwError(ErrorCodeEnum.SENSITIVE_WORD_DUPLICATED)
            }
            entity.word = req.word
        }
        entity.name = req.name
        entity.category = req.category
        entity.action = req.action
        entity.replacement = req.replacement
        entity.description = req.description
        entity.updatedBy = RequestContext.getUserId()?.toString()
        repository.update(entity)
        return entity.toResp()
    }

    @Operation(summary = "删除敏感词")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/sysv1/sensitive-words/{id}", "/admv1/sensitive-words/{id}")
    @RequiresPermission(value = ["system:sensitive_word:delete", "tenant:sensitive_word:delete"])
    fun delete(@PathVariable id: String) {
        val entity = repository.findByUuid(id) ?: throwError(ErrorCodeEnum.SENSITIVE_WORD_NOT_FOUND)
        repository.softDelete(entity.id!!, RequestContext.getUserId()?.toString())
    }

    @Operation(summary = "内容审查（检测/替换敏感词）")
    @PostMapping("/sysv1/sensitive-words/check", "/admv1/sensitive-words/check")
    @RequiresPermission(value = ["system:sensitive_word:check", "tenant:sensitive_word:check"])
    fun check(@RequestBody req: CheckContentReq): CheckResult {
        val (tenantId, spaceId) = scope()
        val words = repository.listActive(tenantId, spaceId)
        val text = req.text
        val hits = mutableListOf<SensitiveHit>()
        var processed = text
        for (w in words) {
            val kw = w.word ?: continue
            if (text.contains(kw)) {
                hits.add(SensitiveHit(word = kw, action = w.action, category = w.category))
                if (w.action == "replace") {
                    val repl = (w.replacement ?: "***")
                    processed = processed.replace(kw, repl)
                }
            }
        }
        val hasBlock = hits.any { it.action == "block" }
        return CheckResult(
            passed = hits.isEmpty(),
            hasBlock = hasBlock,
            needsReview = hits.any { it.action == "review" } && !hasBlock,
            hits = hits,
            processedContent = if (hits.any { it.action == "replace" }) processed else null
        )
    }

    private fun scope(): Pair<Long, Long> =
        if (RequestContext.isSystemTenant()) 0L to 0L
        else (RequestContext.getTenantId() ?: 0L) to (RequestContext.getSpaceId() ?: 0L)
}

data class SaveSensitiveWordReq(
    val name: String? = null,
    val word: String,
    val category: String = "other",
    val action: String = "block",
    val replacement: String? = null,
    val description: String? = null
)

data class CheckContentReq(val text: String)

data class SensitiveHit(
    val word: String,
    val action: String,
    val category: String?
)

data class CheckResult(
    val passed: Boolean,
    val hasBlock: Boolean,
    val needsReview: Boolean,
    val hits: List<SensitiveHit>,
    val processedContent: String?
)

data class SensitiveWordResp(
    /** 敏感词 uuid（对外唯一标识） */
    val id: String,
    val name: String?,
    val word: String?,
    val category: String,
    val action: String,
    val replacement: String?,
    val description: String?,
    val status: Int,
    val updatedAt: OffsetDateTime?
)

fun SensitiveWordEntity.toResp(): SensitiveWordResp = SensitiveWordResp(
    id = uuid!!,
    name = name, word = word, category = category, action = action,
    replacement = replacement, description = description, status = status, updatedAt = updatedAt
)

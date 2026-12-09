package net.uiam.core.service.attribute

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.MemberTagSuggestionResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.dept.service.IOrganizationService
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.repository.AttributeRepository
import tools.jackson.core.type.TypeReference
import tools.jackson.databind.json.JsonMapper

/**
 * 员工标签 AI 建议服务（member-tag-suggestions P3，只读不落库）。
 *
 * 装配成员资料 + 组织路径 + 当前标签 + 空间 LABEL 标签体系 → LLM 建议应挂标签值。
 * LLM 输出的是选项 label，解析器按白名单映射回选项 uuid；确认后由前端走既有
 * PUT /admv1/users/{uuid}/attribute-values 回写。服务本身零写入。
 *
 * 放置 core-biz 的原因：唯一同时可见成员仓储、metadata-biz（implementation）与 dept-api 的模块。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Service
open class MemberTagSuggestionService(
    private val membershipRepository: MembershipRepository,
    private val attributeRepository: AttributeRepository,
    private val organizationService: IOrganizationService,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(MemberTagSuggestionService::class.java)

    /** Jackson 3（应用运行时无 Jackson 2 ObjectMapper bean，与 MembershipAttributeValuesServiceImpl 同款本地构建） */
    private val jsonMapper = JsonMapper.builder().findAndAddModules().build()

    open fun suggest(memberUuid: String): MemberTagSuggestionResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）"
        )
        val tenantId = RequestContext.requireTenantId()
        val membership = membershipRepository.findMembershipByUuid(memberUuid)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "用户不存在")
        if (membership.tenantId != tenantId) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "无权操作该用户")
        }
        val spaceId = membership.spaceId
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "用户缺少空间上下文")
        val membershipId = membership.id
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID")

        // 标签体系：LABEL 字段（值类型必须 multiselect）+ 选项；无体系直接空建议，不打扰 LLM
        val labelFields = attributeRepository.listBySpace(tenantId, spaceId, CATEGORY_LABEL)
        val optionsByField = attributeRepository.listOptionsByFieldIds(labelFields.mapNotNull { it.id })
        val bundles = labelFields.mapNotNull { field ->
            val options = optionsByField[field.id].orEmpty()
                .filter { !it.optionLabel.isNullOrBlank() && !it.uuid.isNullOrBlank() }
            if (field.uuid.isNullOrBlank() || options.isEmpty()) null else field to options
        }
        if (bundles.isEmpty()) {
            return MemberTagSuggestionResp(
                memberId = membership.uuid.orEmpty(),
                memberName = displayMemberName(membership),
                tags = emptyList()
            )
        }

        val taxonomy = bundles.map { (field, options) ->
            MemberTagPromptBuilder.FieldSpec(
                fieldUuid = field.uuid!!,
                name = field.displayName ?: field.fieldKey.orEmpty(),
                optionLabels = options.mapNotNull { it.optionLabel }
            )
        }
        val allowed = bundles.associate { (field, options) ->
            field.uuid!! to options.associate { it.optionLabel!! to it.uuid!! }
        }
        val labelByOptionUuid = bundles.associate { (field, options) ->
            field.uuid!! to options.associate { it.uuid!! to it.optionLabel!! }
        }
        val fieldNameByUuid = taxonomy.associate { it.fieldUuid to it.name }

        val orgPath = organizationService.getOrganizationsByMembership(membershipId, spaceId)
            .mapNotNull { it.name }
            .filter { it.isNotBlank() }
            .joinToString(" / ")
        val userPrompt = MemberTagPromptBuilder.buildUserPrompt(
            profile = buildProfile(membership, orgPath),
            taxonomy = taxonomy,
            currentTags = readCurrentTags(membershipId, bundles.map { it.first })
        )

        val parsed = completeWithRetry(userPrompt, allowed)
        val tags = parsed.mapNotNull { (fieldUuid, optionUuids) ->
            val labels = labelByOptionUuid[fieldUuid] ?: return@mapNotNull null
            MemberTagSuggestionResp.TagSuggestion(
                fieldId = fieldUuid,
                fieldName = fieldNameByUuid[fieldUuid].orEmpty(),
                options = optionUuids.mapNotNull { uuid ->
                    labels[uuid]?.let { MemberTagSuggestionResp.TagOption(uuid = uuid, label = it) }
                }
            ).takeIf { it.options.isNotEmpty() }
        }
        logger.info(
            "员工标签建议生成完成: tenantId={}, memberUuid={}, labelFields={}, suggestedFields={}",
            tenantId, memberUuid, bundles.size, tags.size
        )
        return MemberTagSuggestionResp(
            memberId = membership.uuid.orEmpty(),
            memberName = displayMemberName(membership),
            tags = tags
        )
    }

    private fun completeWithRetry(
        userPrompt: String,
        allowed: Map<String, Map<String, String>>
    ): Map<String, List<String>> {
        try {
            return generate(userPrompt, allowed)
        } catch (first: Exception) {
            logger.info("员工标签建议生成失败，重试 1 次: {}", first.message)
            try {
                return generate(userPrompt, allowed)
            } catch (second: Exception) {
                throwError(ErrorCodeEnum.AI_GENERATION_FAILED, "员工标签建议生成失败: ${second.message}")
            }
        }
    }

    private fun generate(
        userPrompt: String,
        allowed: Map<String, Map<String, String>>
    ): Map<String, List<String>> {
        val response = llmChatClient.complete(
            LlmChatRequest(system = MemberTagPromptBuilder.SYSTEM_PROMPT, user = userPrompt)
        )
        return MemberTagSuggestionParser.parse(response.content, allowed)
    }

    /** extensions 的 `f_<fieldId>` token → 字段显示名 → 存储值（多选拼接；坏 JSON 容忍为空） */
    private fun readCurrentTags(membershipId: Long, labelFields: List<AttributeEntity>): Map<String, String> {
        val json = membershipRepository.listExtensionsByIds(listOf(membershipId))[membershipId] ?: return emptyMap()
        val doc = try {
            jsonMapper.readValue(json, object : TypeReference<Map<String, Any?>>() {})
        } catch (e: Exception) {
            logger.info("成员 extensions 解析失败，按无当前标签处理: {}", e.message)
            return emptyMap()
        }
        val result = LinkedHashMap<String, String>()
        for (field in labelFields) {
            val value = doc[field.storageToken()] ?: continue
            val rendered = when (value) {
                is List<*> -> value.filterIsInstance<String>().joinToString("、")
                else -> value.toString()
            }
            if (rendered.isNotBlank()) {
                result[field.displayName ?: field.fieldKey ?: "未命名字段"] = rendered
            }
        }
        return result
    }

    private fun buildProfile(membership: MembershipEntity, orgPath: String): Map<String, String> {
        val profile = linkedMapOf<String, String>()
        membership.username?.takeIf { it.isNotBlank() }?.let { profile["用户名"] = it }
        membership.displayName?.takeIf { it.isNotBlank() }?.let { profile["显示名"] = it }
        membership.email?.takeIf { it.isNotBlank() }?.let { profile["邮箱"] = it }
        membership.phone?.takeIf { it.isNotBlank() }?.let { profile["手机号"] = it }
        membership.memberType?.takeIf { it.isNotBlank() }?.let { profile["成员类型"] = it }
        membership.positionName?.takeIf { it.isNotBlank() }?.let { profile["岗位"] = it }
        if (orgPath.isNotBlank()) {
            profile["部门路径"] = orgPath
        }
        return profile
    }

    private fun displayMemberName(membership: MembershipEntity): String =
        membership.displayName?.takeIf { it.isNotBlank() } ?: membership.username.orEmpty()

    companion object {
        private const val CATEGORY_LABEL = "label"
    }
}

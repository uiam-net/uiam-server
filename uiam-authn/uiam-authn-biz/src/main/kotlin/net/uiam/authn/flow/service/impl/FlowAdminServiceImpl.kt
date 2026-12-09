package net.uiam.authn.flow.service.impl

import org.springframework.stereotype.Service
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import net.uiam.authn.flow.domain.entity.AuthnAppFlowBindingEntity
import net.uiam.authn.flow.domain.entity.AuthnFlowEntity
import net.uiam.authn.flow.domain.entity.AuthnFlowPolicyBindingEntity
import net.uiam.authn.flow.domain.entity.AuthnFlowStageBindingEntity
import net.uiam.authn.flow.domain.entity.AuthnPolicyEntity
import net.uiam.authn.flow.domain.entity.AuthnStageEntity
import net.uiam.authn.flow.domain.enums.FlowDesignationEnum
import net.uiam.authn.flow.domain.enums.PolicyModeEnum
import net.uiam.authn.flow.domain.enums.StageTypeEnum
import net.uiam.authn.flow.domain.req.BindAppFlowReq
import net.uiam.authn.flow.domain.req.BindPolicyReq
import net.uiam.authn.flow.domain.req.BindStageReq
import net.uiam.authn.flow.domain.req.CreateFlowReq
import net.uiam.authn.flow.domain.req.CreatePolicyReq
import net.uiam.authn.flow.domain.req.CreateStageReq
import net.uiam.authn.flow.domain.resp.FlowResp
import net.uiam.authn.flow.domain.resp.PolicyResp
import net.uiam.authn.flow.domain.resp.StageResp
import net.uiam.authn.flow.policy.FlowPolicyEvaluator
import net.uiam.authn.flow.repository.AuthnAppFlowBindingRepository
import net.uiam.authn.flow.repository.AuthnFlowPolicyBindingRepository
import net.uiam.authn.flow.repository.AuthnFlowRepository
import net.uiam.authn.flow.repository.AuthnFlowStageBindingRepository
import net.uiam.authn.flow.repository.AuthnPolicyRepository
import net.uiam.authn.flow.repository.AuthnStageRepository
import net.uiam.authn.flow.service.IFlowAdminService
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.SpaceRepository
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 认证流程管理面服务实现（task-12）
 *
 * 服务端约束（控制器之外的纵深）：
 * - slug 租户内唯一预检**不过滤软删行**（Task 5 裁决：uk(tenant_id, slug) 不含
 *   deleted_at，先拦历史占用，不许撞 DB 约束裸 500）；
 * - 系统内置行不可经管理面拆改：flow 用 system 标记（禁改禁删）；stage/policy
 *   无 system 列，以 tenant_id=0 种子行识别（修复轮 M1：update/delete 与绑定
 *   目标一律拒绝——无声拆除会等价下线全体租户的默认门控）；
 * - 绑定校验：stage 存在且同租户（仓储租户谓词）、order_num 流程内空闲、
 *   policy 挂载目标 flow / stageBinding 二选一（spec §四 ck 恰一前置到服务层）；
 * - flow 删除级联清理挂载点（绑定仓储 KDoc 契约：服务层负责级联）。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Service
open class FlowAdminServiceImpl(
    private val flowRepository: AuthnFlowRepository,
    private val stageRepository: AuthnStageRepository,
    private val policyRepository: AuthnPolicyRepository,
    private val stageBindingRepository: AuthnFlowStageBindingRepository,
    private val policyBindingRepository: AuthnFlowPolicyBindingRepository,
    private val appBindingRepository: AuthnAppFlowBindingRepository,
    private val spaceRepository: SpaceRepository,
    private val applicationRepository: ApplicationRepository,
    private val conditionEvaluator: FlowPolicyEvaluator,
) : IFlowAdminService {

    /** stage config wire（Map）↔ 存储（JSON 原文，null=类型默认）互转：Jackson 3 + KotlinModule */
    private val objectMapper: ObjectMapper = JsonMapper.builder().findAndAddModules().build()

    // ---------- flow ----------

    override fun createFlow(req: CreateFlowReq): FlowResp {
        val tenantId = RequestContext.requireTenantId()
        validateDesignation(req.designation)
        val slug = req.slug.trim()
        requireSlugFree(tenantId, slug, excludeId = null)
        val entity = flowRepository.insert(
            AuthnFlowEntity(
                tenantId = tenantId,
                slug = slug,
                name = req.name.trim(),
                designation = req.designation.trim().uppercase(),
                enabled = req.enabled,
                description = req.description?.trim(),
                createdBy = RequestContext.getUserId(),
                updatedBy = RequestContext.getUserId(),
            )
        )
        return toResp(entity, stageCount = 0)
    }

    override fun listFlows(q: String?, pageNum: Long, pageSize: Long): PageResult<FlowResp> {
        val tenantId = RequestContext.requireTenantId()
        val page = flowRepository.list(tenantId, q, pageNum, pageSize)
        return PageResult(
            page.data.map { toResp(it, stageCount = stageBindingRepository.listByFlowOrdered(it.id ?: 0L).size) },
            page.pagination,
        )
    }

    override fun getFlow(uuid: String): FlowResp? {
        return requireFlow(uuid)?.let { toResp(it, stageCount = countBindings(it)) }
    }

    override fun updateFlow(uuid: String, req: CreateFlowReq): FlowResp {
        val tenantId = RequestContext.requireTenantId()
        val existing = requireFlow(uuid)
            ?: throwError(ErrorCodeEnum.FLOW_NOT_FOUND, "认证流程不存在: $uuid")
        if (existing.isSystem()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "系统内置流程不可修改")
        }
        validateDesignation(req.designation)
        val slug = req.slug.trim()
        if (slug != existing.slug) {
            requireSlugFree(tenantId, slug, excludeId = existing.id)
        }
        existing.slug = slug
        existing.name = req.name.trim()
        existing.designation = req.designation.trim().uppercase()
        existing.enabled = req.enabled
        existing.description = req.description?.trim()
        existing.updatedBy = RequestContext.getUserId()
        return toResp(flowRepository.update(existing), stageCount = countBindings(existing))
    }

    override fun deleteFlow(uuid: String): FlowResp {
        val existing = requireFlow(uuid)
            ?: throwError(ErrorCodeEnum.FLOW_NOT_FOUND, "认证流程不存在: $uuid")
        if (existing.isSystem()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "系统内置流程不可删除")
        }
        val flowId = existing.id
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "流程内部ID缺失: $uuid")
        val bindings = stageBindingRepository.listByFlowOrdered(flowId)
        // 挂载点级联清理：flow 级 policy 绑定 + 各 stage binding 上的 binding 级
        // policy 绑定 + stage 绑定本体（均为物理删除，见各仓储 KDoc）
        policyBindingRepository.deleteByFlow(flowId)
        bindings.forEach { binding ->
            val bindingId = binding.id ?: return@forEach
            policyBindingRepository.deleteByStageBinding(bindingId)
        }
        stageBindingRepository.deleteByFlow(flowId)
        flowRepository.softDelete(flowId)
        return toResp(existing, stageCount = bindings.size)
    }

    override fun bindStage(flowUuid: String, req: BindStageReq): FlowResp {
        val flow = requireFlow(flowUuid)
            ?: throwError(ErrorCodeEnum.FLOW_NOT_FOUND, "认证流程不存在: $flowUuid")
        if (flow.tenantId == 0L) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "系统内置流程不可修改绑定")
        }
        val flowId = flow.id
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "流程内部ID缺失: $flowUuid")
        throwError(
            should = req.orderNum < 0,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            message = "执行顺序非法（须 >= 0）: order_num=${req.orderNum}",
        )
        val stage = stageRepository.findByUuid(req.stageUuid.trim())
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "认证阶段不存在: ${req.stageUuid}")
        if (stage.tenantId == 0L) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "系统内置阶段不可绑定")
        }
        val stageId = stage.id
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "阶段内部ID缺失: ${req.stageUuid}")
        throwError(
            should = stageBindingRepository.listByFlowOrdered(flowId).any { it.orderNum == req.orderNum },
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            message = "执行顺序已被占用: order_num=${req.orderNum}",
        )
        stageBindingRepository.insert(
            AuthnFlowStageBindingEntity(
                tenantId = flow.tenantId ?: RequestContext.requireTenantId(),
                flowId = flowId,
                stageId = stageId,
                orderNum = req.orderNum,
                createdBy = RequestContext.getUserId(),
                updatedBy = RequestContext.getUserId(),
            )
        )
        return toResp(flow, stageCount = countBindings(flow))
    }

    override fun bindPolicy(flowUuid: String?, stageBindingUuid: String?, req: BindPolicyReq): PolicyResp {
        val targetFlowUuid = flowUuid?.trim()?.takeIf { it.isNotEmpty() }
        val targetStageBindingUuid = stageBindingUuid?.trim()?.takeIf { it.isNotEmpty() }
        throwError(
            should = targetFlowUuid == null && targetStageBindingUuid == null,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            message = "策略挂载目标须二选一：flow（flow_uuid）或流程-阶段绑定（stage_binding_uuid）",
        )
        val policy = policyRepository.findByUuid(req.policyUuid.trim())
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "认证策略不存在: ${req.policyUuid}")
        val policyId = policy.id
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "策略内部ID缺失: ${req.policyUuid}")
        // M1：系统内置行（tenant_id=0 种子行）不可作为绑定目标
        if (policy.tenantId == 0L) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "系统内置策略不可绑定")
        }
        val flow = requireFlow(
            targetFlowUuid
                ?: throwError(
                    ErrorCodeEnum.VALIDATION_ERROR,
                    "binding 级挂载（stage_binding_uuid=$targetStageBindingUuid）需同时提供流程上下文 flow_uuid",
                )
        ) ?: throwError(ErrorCodeEnum.FLOW_NOT_FOUND, "认证流程不存在: $flowUuid")
        if (flow.tenantId == 0L) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "系统内置流程不可修改绑定")
        }
        val binding = AuthnFlowPolicyBindingEntity(
            tenantId = flow.tenantId ?: RequestContext.requireTenantId(),
            policyId = policyId,
            negate = req.negate,
            createdBy = RequestContext.getUserId(),
            updatedBy = RequestContext.getUserId(),
        )
        if (targetStageBindingUuid != null) {
            // binding 级挂载：目标 stage binding 必须存在且属于给定流程
            val flowId = flow.id
                ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "流程内部ID缺失: $flowUuid")
            val stageBinding = stageBindingRepository.listByFlowOrdered(flowId)
                .find { it.uuid == targetStageBindingUuid }
                ?: throwError(
                    ErrorCodeEnum.RESOURCE_NOT_FOUND,
                    "流程-阶段绑定不存在: $targetStageBindingUuid",
                )
            binding.stageBindingId = stageBinding.id
        } else {
            // flow 级挂载
            binding.flowId = flow.id
        }
        policyBindingRepository.insert(binding)
        return toResp(policy)
    }

    override fun unbindPolicy(flowUuid: String, policyUuid: String, stageBindingUuid: String?) {
        val flow = requireFlow(flowUuid)
            ?: throwError(ErrorCodeEnum.FLOW_NOT_FOUND, "认证流程不存在: $flowUuid")
        if (flow.tenantId == 0L) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "系统内置流程不可修改绑定")
        }
        val flowId = flow.id
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "流程内部ID缺失: $flowUuid")
        val policy = policyRepository.findByUuid(policyUuid.trim())
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "认证策略不存在: $policyUuid")
        val policyId = policy.id
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "策略内部ID缺失: $policyUuid")
        val targetStageBindingUuid = stageBindingUuid?.trim()?.takeIf { it.isNotEmpty() }
        if (targetStageBindingUuid != null) {
            // binding 级解绑：目标 stage binding 须属于该 flow 且确有此策略挂载
            val stageBinding = stageBindingRepository.listByFlowOrdered(flowId)
                .find { it.uuid == targetStageBindingUuid }
                ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "流程-阶段绑定不存在: $targetStageBindingUuid")
            val stageBindingId = stageBinding.id
                ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "绑定内部ID缺失: $targetStageBindingUuid")
            throwError(
                should = policyBindingRepository.listByStageBinding(stageBindingId).none { it.policyId == policyId },
                errorCode = ErrorCodeEnum.RESOURCE_NOT_FOUND,
                message = "该流程-阶段绑定未挂载此策略: $policyUuid",
            )
            policyBindingRepository.deleteByStageBindingAndPolicy(stageBindingId, policyId)
        } else {
            // flow 级解绑
            throwError(
                should = policyBindingRepository.listByFlow(flowId).none { it.policyId == policyId },
                errorCode = ErrorCodeEnum.RESOURCE_NOT_FOUND,
                message = "该流程未挂载此策略: $policyUuid",
            )
            policyBindingRepository.deleteByFlowAndPolicy(flowId, policyId)
        }
    }

    override fun bindAppFlow(req: BindAppFlowReq): FlowResp {
        val tenantId = RequestContext.requireTenantId()
        validateDesignation(req.designation)
        val designation = req.designation.trim().uppercase()
        val appUuid = req.appUuid.trim()
        val app = applicationRepository.findAppByUuid(appUuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "应用不存在: $appUuid")
        val appTenantId = app.tenantId
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "应用租户ID缺失: $appUuid")
        throwError(
            should = appTenantId != tenantId,
            errorCode = ErrorCodeEnum.INVALID_PARAMETER,
            message = "应用不属于当前租户: $appUuid",
        )
        val appId = app.id
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "应用内部ID缺失: $appUuid")
        val slug = req.flowSlug.trim()
        // flow 可达性：应用所属租户内可达（租户流程优先、系统内置回退）——
        // 与 FlowResolver.resolveSlug 同源查询（spec §五 解析链第 2 步的写入侧对偶）
        val flow = flowRepository.findByTenantAndSlug(appTenantId, slug)?.takeIf { it.isActive() }
            ?: flowRepository.findSystemBySlug(slug)?.takeIf { it.isActive() }
            ?: throwError(ErrorCodeEnum.FLOW_NOT_FOUND, "流程在该应用所属租户不可达: $slug")
        // upsert：同 (application_id, designation) 物理删除旧绑定后重写
        appBindingRepository.deleteByApplication(appId, designation)
        appBindingRepository.insert(
            AuthnAppFlowBindingEntity(
                tenantId = appTenantId,
                applicationId = appId,
                designation = designation,
                flowSlug = slug,
                createdBy = RequestContext.getUserId(),
                updatedBy = RequestContext.getUserId(),
            )
        )
        return toResp(flow, stageCount = countBindings(flow))
    }

    override fun unbindAppFlow(appUuid: String, designation: String) {
        val tenantId = RequestContext.requireTenantId()
        validateDesignation(designation)
        val normalizedDesignation = designation.trim().uppercase()
        val app = applicationRepository.findAppByUuid(appUuid.trim())
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "应用不存在: $appUuid")
        val appTenantId = app.tenantId
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "应用租户ID缺失: $appUuid")
        throwError(
            should = appTenantId != tenantId,
            errorCode = ErrorCodeEnum.INVALID_PARAMETER,
            message = "应用不属于当前租户: $appUuid",
        )
        val appId = app.id
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "应用内部ID缺失: $appUuid")
        throwError(
            should = appBindingRepository.findByApplication(appId, normalizedDesignation) == null,
            errorCode = ErrorCodeEnum.RESOURCE_NOT_FOUND,
            message = "应用流程绑定不存在: $appUuid / $normalizedDesignation",
        )
        appBindingRepository.deleteByApplication(appId, normalizedDesignation)
    }

    // ---------- stage ----------

    override fun createStage(req: CreateStageReq): StageResp {
        val tenantId = RequestContext.requireTenantId()
        validateStageType(req.stageType)
        val entity = stageRepository.insert(
            AuthnStageEntity(
                tenantId = tenantId,
                name = req.name.trim(),
                stageType = req.stageType.trim().uppercase(),
                config = toJsonConfig(req.config),
                enabled = req.enabled,
                createdBy = RequestContext.getUserId(),
                updatedBy = RequestContext.getUserId(),
            )
        )
        return toResp(entity)
    }

    override fun listStages(q: String?, pageNum: Long, pageSize: Long): PageResult<StageResp> {
        val page = stageRepository.list(RequestContext.requireTenantId(), q, pageNum, pageSize)
        return PageResult(page.data.map(::toResp), page.pagination)
    }

    override fun getStage(uuid: String): StageResp? = stageRepository.findByUuid(uuid)?.let(::toResp)

    override fun updateStage(uuid: String, req: CreateStageReq): StageResp {
        val existing = stageRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "认证阶段不存在: $uuid")
        if (existing.tenantId == 0L) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "系统内置阶段不可修改")
        }
        validateStageType(req.stageType)
        existing.name = req.name.trim()
        existing.stageType = req.stageType.trim().uppercase()
        existing.config = toJsonConfig(req.config)
        existing.enabled = req.enabled
        existing.updatedBy = RequestContext.getUserId()
        return toResp(stageRepository.update(existing))
    }

    override fun deleteStage(uuid: String): StageResp {
        val existing = stageRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "认证阶段不存在: $uuid")
        if (existing.tenantId == 0L) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "系统内置阶段不可删除")
        }
        val stageId = existing.id
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "阶段内部ID缺失: $uuid")
        stageRepository.softDelete(stageId)
        return toResp(existing)
    }

    // ---------- policy ----------

    override fun createPolicy(req: CreatePolicyReq): PolicyResp {
        val tenantId = RequestContext.requireTenantId()
        validateMode(req.mode)
        validateConditionOrThrow(req.condition)
        val spaceId = resolveSpaceId(tenantId, req.spaceUuid)
        val entity = policyRepository.insert(
            AuthnPolicyEntity(
                tenantId = tenantId,
                spaceId = spaceId,
                name = req.name.trim(),
                mode = req.mode.trim().uppercase(),
                condition = req.condition?.trim(),
                enabled = req.enabled,
                createdBy = RequestContext.getUserId(),
                updatedBy = RequestContext.getUserId(),
            )
        )
        return toResp(entity)
    }

    override fun listPolicies(q: String?, pageNum: Long, pageSize: Long): PageResult<PolicyResp> {
        val page = policyRepository.list(RequestContext.requireTenantId(), spaceId = null, q = q, page = pageNum, size = pageSize)
        return PageResult(page.data.map(::toResp), page.pagination)
    }

    override fun getPolicy(uuid: String): PolicyResp? = policyRepository.findByUuid(uuid)?.let(::toResp)

    override fun updatePolicy(uuid: String, req: CreatePolicyReq): PolicyResp {
        val tenantId = RequestContext.requireTenantId()
        val existing = policyRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "认证策略不存在: $uuid")
        if (existing.tenantId == 0L) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "系统内置策略不可修改")
        }
        validateMode(req.mode)
        validateConditionOrThrow(req.condition)
        existing.spaceId = resolveSpaceId(tenantId, req.spaceUuid)
        existing.name = req.name.trim()
        existing.mode = req.mode.trim().uppercase()
        existing.condition = req.condition?.trim()
        existing.enabled = req.enabled
        existing.updatedBy = RequestContext.getUserId()
        return toResp(policyRepository.update(existing))
    }

    override fun deletePolicy(uuid: String): PolicyResp {
        val existing = policyRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "认证策略不存在: $uuid")
        if (existing.tenantId == 0L) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "系统内置策略不可删除")
        }
        val policyId = existing.id
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "策略内部ID缺失: $uuid")
        policyRepository.softDelete(policyId)
        return toResp(existing)
    }

    // ---------- 校验 ----------

    override fun validateCondition(condition: String): List<String> = conditionEvaluator.validateCondition(condition)

    // ================================ 内部 ================================

    private fun requireFlow(uuid: String): AuthnFlowEntity? = flowRepository.findByUuid(uuid)

    /** slug 唯一预检：**不过滤 DELETED_AT**（Task 5 裁决），活跃冲突与历史占用分别提示 */
    private fun requireSlugFree(tenantId: Long, slug: String, excludeId: Long?) {
        val hit = flowRepository.findByTenantAndSlugAny(tenantId, slug) ?: return
        if (excludeId != null && hit.id == excludeId) {
            return
        }
        if (hit.deletedAt != null) {
            throwError(
                ErrorCodeEnum.VALIDATION_ERROR,
                "流程标识已被历史流程占用: $slug（该 slug 存在软删历史流程，如需复用请更换标识或联系管理员恢复）",
            )
        }
        throwError(ErrorCodeEnum.VALIDATION_ERROR, "流程标识已存在: $slug")
    }

    private fun validateDesignation(designation: String) {
        throwError(
            should = FlowDesignationEnum.entries.none { it.name == designation.trim().uppercase() },
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            message = "非法流程用途（应为 AUTHENTICATION）: $designation",
        )
    }

    private fun validateStageType(stageType: String) {
        throwError(
            should = StageTypeEnum.entries.none { it.name == stageType.trim().uppercase() },
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            message = "非法阶段类型（应为 IDENTIFICATION/MFA_VALIDATE/TENANT_SELECTION/METHOD_CHOOSER）: $stageType",
        )
    }

    private fun validateMode(mode: String) {
        throwError(
            should = PolicyModeEnum.entries.none { it.name == mode.trim().uppercase() },
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            message = "非法策略模式（应为 REQUIRE/DENY）: $mode",
        )
    }

    /** 条件表达式随 create/update 落库前校验（同 ABAC 风格），非法 → VALIDATION_ERROR */
    private fun validateConditionOrThrow(condition: String?) {
        if (condition.isNullOrBlank()) {
            return
        }
        val errors = conditionEvaluator.validateCondition(condition)
        throwError(
            should = errors.isNotEmpty(),
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            message = "条件表达式非法: ${errors.joinToString("; ")}",
        )
    }

    /** 空间作用域解析：uuid → 内部 id；须为本租户空间；null = 租户全局 */
    private fun resolveSpaceId(tenantId: Long, spaceUuid: String?): Long? {
        if (spaceUuid.isNullOrBlank()) {
            return null
        }
        val space = spaceRepository.findSpaceByUuid(spaceUuid.trim())
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "空间不存在: $spaceUuid")
        throwError(
            should = space.tenantId != null && space.tenantId != tenantId,
            errorCode = ErrorCodeEnum.INVALID_PARAMETER,
            message = "空间不属于当前租户: $spaceUuid",
        )
        return space.id
    }

    private fun countBindings(flow: AuthnFlowEntity): Int =
        stageBindingRepository.listByFlowOrdered(flow.id ?: 0L).size

    /** wire config（Map）→ 存储 JSON 原文；null = 类型默认配置 */
    private fun toJsonConfig(config: Map<String, Any?>?): String? =
        config?.let { objectMapper.writeValueAsString(it) }

    /** 存储 JSON 原文 → wire config（Map）；null/空/损坏 → emptyMap */
    private fun fromJsonConfig(raw: String?): Map<String, Any?> {
        if (raw.isNullOrBlank()) {
            return emptyMap()
        }
        return runCatching {
            @Suppress("UNCHECKED_CAST")
            objectMapper.readValue(raw, Map::class.java) as Map<String, Any?>
        }.getOrDefault(emptyMap())
    }

    private fun toResp(entity: AuthnFlowEntity, stageCount: Int): FlowResp = FlowResp(
        uuid = entity.uuid ?: "",
        slug = entity.slug ?: "",
        name = entity.name ?: "",
        designation = entity.designation,
        enabled = entity.enabled,
        system = entity.system,
        stageCount = stageCount,
    )

    private fun toResp(entity: AuthnStageEntity): StageResp = StageResp(
        uuid = entity.uuid ?: "",
        name = entity.name ?: "",
        stageType = entity.stageType,
        config = fromJsonConfig(entity.config),
        enabled = entity.enabled,
    )

    private fun toResp(entity: AuthnPolicyEntity): PolicyResp = PolicyResp(
        uuid = entity.uuid ?: "",
        name = entity.name ?: "",
        mode = entity.mode,
        condition = entity.condition,
        enabled = entity.enabled,
        spaceUuid = entity.spaceId?.let { spaceRepository.findSpaceById(it)?.uuid },
    )
}

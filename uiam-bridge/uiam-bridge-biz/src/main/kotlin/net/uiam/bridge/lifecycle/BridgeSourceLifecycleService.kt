package net.uiam.bridge.lifecycle

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.req.ApplicationSecretRotateReq
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.IApplicationSecretService
import net.uiam.authz.service.IRoleService
import net.uiam.authz.service.ITenantPermissionService
import net.uiam.bridge.domain.req.BridgeClaimReq
import net.uiam.bridge.domain.req.SovereigntyTransitionReq
import net.uiam.bridge.domain.resp.BridgeClaimResp
import net.uiam.bridge.domain.resp.IdentitySourceRotateSecretResp
import net.uiam.bridge.service.IBridgeSourceLifecycleService
import net.uiam.bridge.service.IdentitySourceRespAssembler
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.domain.req.IdentitySourceCreateReq
import net.uiam.core.domain.resp.IdentitySourceResp
import net.uiam.core.domain.resp.IdentitySourceSidecarCredentialsResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.IIdentitySourceService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.dept.service.IOrganizationService
import java.util.UUID

/**
 * ERP Sidecar 身份源生命周期服务（legacy ERP sidecar bridge 管理面）。
 *
 * 职责（spec §管理端 API / §主权状态机）：
 * - [createSidecarSource]：绑定空间 + 供给专用 M2M 应用（client_credentials），
 *   明文凭据一次性随 `sidecar_credentials` 出网；源行以 `erp_master` 起步；
 * - [rotateSecret]：双密钥重叠轮换，源行只留明文后 4 位脱敏尾巴；
 * - [transitionSovereignty]：三阶段主权状态机（合法边白名单 + writeback 约束）；
 * - [claim]：hybrid 阶段把绑定从源端托管切换为 UIAM 本地可写；
 * - [deleteSource]：有绑定即拒绝；否则停用 M2M 应用并软删源行。
 *
 * @author UIAM Team
 */
@Service
open class BridgeSourceLifecycleService(
    private val identitySourceRepository: IdentitySourceRepository,
    private val bindingRepository: IdentitySourceBindingRepository,
    private val tenantRepository: TenantRepository,
    private val spaceRepository: SpaceRepository,
    private val applicationAdminService: IApplicationAdminService,
    private val applicationSecretService: IApplicationSecretService,
    private val identitySourceService: IIdentitySourceService,
    private val organizationService: IOrganizationService,
    private val membershipService: IMembershipBaseService,
    private val roleService: IRoleService,
    private val tenantPermissionService: ITenantPermissionService,
    private val assembler: IdentitySourceRespAssembler,
) : IBridgeSourceLifecycleService {

    // ================================ create ================================

    @Transactional
    override fun createSidecarSource(tenantId: Long, req: IdentitySourceCreateReq): IdentitySourceResp {
        val scim = req.type == IdentitySourceRepository.SOURCE_TYPE_SCIM
        if (scim && (req.passThroughAuthEnabled || req.writebackEnabled)) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "SCIM 入站来源不支持回源验密或 ERP 回写")
        }
        // 主权初值固定 erp_master：回写（UIAM → ERP）在主权还在源端时没有意义
        if (req.writebackEnabled) {
            throwError(
                ErrorCodeEnum.SOVEREIGNTY_TRANSITION_INVALID,
                "主权在 ERP 源（erp_master）时不能启用回写，请先切换到 hybrid/uiam_master",
            )
        }

        // Provisioned identities are scoped to the source's space.
        val sourceLabel = if (scim) "SCIM" else "ERP Sidecar"
        val spaceUuid = req.spaceUuid?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "$sourceLabel 身份源必须填写 space_uuid")
        val space = spaceRepository.findSpaceByUuid(spaceUuid)?.takeIf { !scim || (it.tenantId == tenantId && it.isEnabled() && !it.isDeleted()) }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "空间不存在: $spaceUuid")
        val spaceInternalId = space.id ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "空间内部ID缺失: $spaceUuid")

        // M2M 应用挂租户内部 id 供给（IApplicationAdminService 契约 = 数字内部 id 字符串，
        // 与 SystemInitService/OAuth2ManagementController 同口径；Task 12 E2E 实证：
        // 传租户 uuid 会在 ApplicationAdminServiceImpl.doCreateApplication 的
        // tenantId.toLongOrNull() 处炸 500「租户ID格式错误」）
        val tenant = tenantRepository.findTenantById(tenantId)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: $tenantId")

        val app = applicationAdminService.createApplication(tenantId.toString(), sidecarApplicationReq(req, spaceInternalId))

        val entity = IdentitySourceEntity(
            tenantId = tenantId,
            name = req.name,
            code = req.code,
            type = if (scim) IdentitySourceRepository.SOURCE_TYPE_SCIM else SOURCE_TYPE_SIDECAR,
            status = 1,
            config = req.config,
            syncEnabled = false,
            spaceId = spaceInternalId,
            sovereigntyMode = SovereigntyMode.ERP_MASTER,
            passThroughAuthEnabled = req.passThroughAuthEnabled,
            writebackEnabled = req.writebackEnabled,
            sidecarApplicationId = app.internalId,
            sidecarSecretSuffix = app.clientSecret?.takeLast(4),
        )
        identitySourceRepository.insert(entity)

        // 一次性凭据只在创建响应中出现；此后 reads 只见脱敏尾巴
        return assembler.toResp(entity).copy(
            sidecarCredentials = sidecarCredentials(app),
            internalSidecarApplicationId = app.internalId,
        )
    }

    /** Sidecar M2M 应用创建请求：SERVICE 类型 + 仅 client_credentials + SA 载体 + erp_sidecar 标签。 */
    private fun sidecarApplicationReq(req: IdentitySourceCreateReq, spaceInternalId: Long): ApplicationCreateReq {
        val codeSuffix = req.code?.trim()?.lowercase()
            ?.replace(Regex("[^a-z0-9]+"), "-")
            ?.trim('-')
            ?.takeIf { it.isNotBlank() }
            ?: UUID.randomUUID().toString().take(8)
        val scim = req.type == IdentitySourceRepository.SOURCE_TYPE_SCIM
        val sourceLabel = if (scim) "SCIM" else "ERP Sidecar"
        return ApplicationCreateReq(
            code = if (scim) "scim-$codeSuffix" else "erp-sidecar-$codeSuffix",
            name = "$sourceLabel · ${req.name}",
            description = "$sourceLabel 身份源「${req.name}」的专用 M2M 应用",
            appType = APP_TYPE_SERVICE,
            grantTypes = listOf(GRANT_TYPE_CLIENT_CREDENTIALS),
            logoUrl = null,
            homeUrl = null,
            privacyUrl = null,
            termsUrl = null,
            tags = listOf(if (scim) IdentitySourceRepository.SOURCE_TYPE_SCIM else SIDECAR_TAG),
            spaceId = spaceInternalId,
            serviceAccountMemberType = SERVICE_ACCOUNT_MEMBER_TYPE,
        )
    }

    private fun sidecarCredentials(app: ApplicationSecretResp): IdentitySourceSidecarCredentialsResp {
        return IdentitySourceSidecarCredentialsResp(
            clientId = app.clientId ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "应用 clientId 缺失"),
            clientSecret = app.clientSecret ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "应用 clientSecret 缺失"),
            secretExposedAt = app.secretExposedAt,
        )
    }

    // ================================ rotateSecret ================================

    @Transactional
    override fun rotateSecret(sourceUuid: String): IdentitySourceRotateSecretResp {
        val entity = requireSidecarSource(sourceUuid)
        val applicationId = entity.sidecarApplicationId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "该身份源未绑定 Sidecar 应用，无法轮换密钥")

        // 双密钥重叠轮换：新明文仅本次返回，旧密钥宽限并行
        val rotated = applicationSecretService.rotateSecret(applicationId.toString(), ApplicationSecretRotateReq())
        identitySourceRepository.updateSidecarCredential(entity.id!!, applicationId, rotated.clientSecret.takeLast(4))

        val clientId = applicationAdminService.getApplication(applicationId.toString())?.clientId
            ?: throwError(ErrorCodeEnum.IDENTITY_SOURCE_NOT_FOUND, "Sidecar 应用不存在: $applicationId")
        return IdentitySourceRotateSecretResp(
            clientId = clientId,
            clientSecret = rotated.clientSecret,
            secretExposedAt = rotated.secretExposedAt,
            oldSecretExpiresAt = rotated.oldSecretExpiresAt,
        )
    }

    // ================================ transitionSovereignty ================================

    /**
     * 三阶段主权切换：进入 `uiam_master` 解锁该源全部绑定（`managed_by_source = false`）；
     * 进入 `erp_master` 重新上锁全部绑定（`managed_by_source = true`，与解锁互逆）。
     *
     * 合法边白名单 + writeback 约束见方法体；切换与托管位批量变更同事务。
     */
    @Transactional
    override fun transitionSovereignty(sourceUuid: String, req: SovereigntyTransitionReq): IdentitySourceResp {
        val entity = requireSidecarSource(sourceUuid)
        val from = entity.sovereigntyMode
        val target = req.targetMode
        if (entity.type == IdentitySourceRepository.SOURCE_TYPE_SCIM && req.writebackEnabled == true) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "SCIM 入站来源不支持 ERP 回写")
        }

        // 回写约束：只看切换后的主权模式——结果为 erp_master 时不能带 writeback_enabled = true；
        // erp_master → hybrid 同调用启用回写是合法路径（hybrid 阶段允许回写，spec §4.2）
        if (req.writebackEnabled == true && target == SovereigntyMode.ERP_MASTER) {
            throwError(
                ErrorCodeEnum.SOVEREIGNTY_TRANSITION_INVALID,
                "主权在 ERP 源（erp_master）时不能启用回写，请先切换到 hybrid/uiam_master",
            )
        }
        // 评审修复（D10）：目标 erp_master 时回写强制关闭——请求不带 writeback_enabled
        // （= 保持现值）也不能把 hybrid 阶段的 true 带回源端主权
        val effectiveWriteback = if (target == SovereigntyMode.ERP_MASTER) false else req.writebackEnabled

        // 合法边白名单：erp_master→hybrid / hybrid→erp_master / hybrid→uiam_master / uiam_master→hybrid(force)
        val allowed = when (from) {
            SovereigntyMode.ERP_MASTER -> target == SovereigntyMode.HYBRID
            SovereigntyMode.HYBRID -> target == SovereigntyMode.ERP_MASTER || target == SovereigntyMode.UIAM_MASTER
            SovereigntyMode.UIAM_MASTER -> target == SovereigntyMode.HYBRID && req.force
        }
        if (!allowed) {
            throwError(
                ErrorCodeEnum.SOVEREIGNTY_TRANSITION_INVALID,
                "不支持的主权切换: ${from.code} → ${target.code}" +
                    if (from == SovereigntyMode.UIAM_MASTER && target == SovereigntyMode.HYBRID) "（回退需 force = true）" else "",
            )
        }

        // 进入 uiam_master：源端托管全面解锁（绑定全部 managed_by_source = false）
        if (target == SovereigntyMode.UIAM_MASTER) {
            bindingRepository.setManaged(entity.id!!, null, null, false)
        }

        // 回到 erp_master：源端恢复唯一事实源，全部绑定重新上锁（managed_by_source = true，
        // 与进入 uiam_master 的解锁互逆）；hybrid 阶段被接管并编辑过的实体由下一轮拉取按设计覆盖，
        // UIAM 侧写入重新以 409 source_managed_readonly 拒绝
        if (target == SovereigntyMode.ERP_MASTER) {
            bindingRepository.setManaged(entity.id!!, null, null, true)
        }

        identitySourceRepository.updateBridgeFlags(entity.id!!, target, null, effectiveWriteback)
        return assembler.toResp(entity.copy(sovereigntyMode = target, writebackEnabled = effectiveWriteback ?: entity.writebackEnabled))
    }

    // ================================ claim ================================

    @Transactional
    override fun claim(sourceUuid: String, req: BridgeClaimReq): BridgeClaimResp {
        val entity = requireSidecarSource(sourceUuid)
        val scim = entity.type == IdentitySourceRepository.SOURCE_TYPE_SCIM
        if (entity.sovereigntyMode != SovereigntyMode.HYBRID) {
            throwError(ErrorCodeEnum.SOVEREIGNTY_CLAIM_NOT_ALLOWED, "仅混合主权（hybrid）阶段允许接管实体，当前为 ${entity.sovereigntyMode.code}")
        }
        if (scim && req.entityType != null && req.entityType !in setOf(BridgeEntityType.USER, BridgeEntityType.GROUP)) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "SCIM 来源支持接管用户和用户组")
        }

        if (req.claimAll) {
            // 评审修复（D10）：claim_all 携带 entity_type 时只解锁该实体族——
            // entityType=null 才是「全类型」语义（setManaged 契约见仓储注释）
            val claimed = bindingRepository.setManaged(entity.id!!, req.entityType, null, false)
            return BridgeClaimResp(entityType = req.entityType, claimed = claimed)
        }

        val entityType = req.entityType
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "uuids 接管必须指定 entity_type（或改用 claim_all）")
        val uuids = req.uuids?.takeIf { it.isNotEmpty() }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "uuids 不能为空（或改用 claim_all）")

        val internalIds = if (scim) {
            bindingRepository.findByUuids(entity.id!!, entityType, uuids).mapNotNull { it.internalId }.distinct()
        } else {
            resolveInternalIds(entity.id!!, entityType, uuids)
        }
        val claimed = if (internalIds.isEmpty()) 0 else bindingRepository.setManaged(entity.id!!, entityType, internalIds, false)
        return BridgeClaimResp(entityType = entityType, claimed = claimed)
    }

    /** uuids → UIAM 内部 id（role_assignment 语义为绑定 uuid，其余经业务服务解析）。 */
    private fun resolveInternalIds(
        sourceId: Long,
        entityType: BridgeEntityType,
        uuids: List<String>,
    ): List<Long> = when (entityType) {
        BridgeEntityType.ORG -> uuids.mapNotNull { organizationService.getByUuid(it)?.internalId }
        BridgeEntityType.USER -> uuids.mapNotNull { membershipService.getByUuid(it)?.internalId }
        BridgeEntityType.ROLE -> uuids.mapNotNull { roleService.getByUuid(it)?.internalId }
        BridgeEntityType.PERMISSION -> uuids.mapNotNull { tenantPermissionService.getTenantPermission(it).internalId }
        BridgeEntityType.ROLE_ASSIGNMENT -> bindingRepository.findByUuids(sourceId, entityType, uuids).mapNotNull { it.internalId }
        BridgeEntityType.GROUP -> emptyList()
    }.distinct()

    // ================================ delete ================================

    @Transactional
    override fun deleteSource(sourceUuid: String) {
        val entity = requireSidecarSource(sourceUuid)

        val bindings = bindingRepository.countBySource(entity.id!!)
        if (bindings > 0) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "该身份源仍有同步绑定，无法删除")
        }

        // 停用绑定的 M2M 应用（吊销 token + 置停用），再软删源行
        entity.sidecarApplicationId?.let { applicationAdminService.suspendApplication(it.toString()) }
        identitySourceService.delete(sourceUuid)
    }

    // ================================ private ================================

    /** Load a source with a dedicated client and serialize SCIM administration with provisioning writes. */
    private fun requireSidecarSource(sourceUuid: String): IdentitySourceEntity {
        val entity = identitySourceRepository.findByUuid(sourceUuid)
            ?: throwError(ErrorCodeEnum.IDENTITY_SOURCE_NOT_FOUND, "身份源不存在: $sourceUuid")
        if (!IdentitySourceRepository.hasBoundProvisioningClient(entity.type)) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "该操作需要绑定专用客户端的身份源（当前类型: ${entity.type}）")
        }
        if (entity.id == null) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "身份源内部ID缺失: $sourceUuid")
        }
        if (entity.type != IdentitySourceRepository.SOURCE_TYPE_SCIM) return entity
        val tenantId = entity.tenantId ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "身份源缺少租户")
        return identitySourceRepository.lockForProvisioning(entity.id!!, tenantId)
            ?: throwError(ErrorCodeEnum.IDENTITY_SOURCE_NOT_FOUND, "身份源不存在: $sourceUuid")
    }

    private companion object {
        const val SOURCE_TYPE_SIDECAR = IdentitySourceRepository.SOURCE_TYPE_SIDECAR
        const val APP_TYPE_SERVICE = "SERVICE"
        const val GRANT_TYPE_CLIENT_CREDENTIALS = "client_credentials"
        const val SERVICE_ACCOUNT_MEMBER_TYPE = "SERVICE_ACCOUNT"
        const val SIDECAR_TAG = "erp_sidecar"
    }
}

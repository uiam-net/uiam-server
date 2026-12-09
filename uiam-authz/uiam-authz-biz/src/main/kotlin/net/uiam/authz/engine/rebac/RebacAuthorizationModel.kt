package net.uiam.authz.engine.rebac

import org.springframework.beans.factory.ObjectProvider
import org.springframework.stereotype.Component
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationModel
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.service.RebacEngineSpi

/**
 * ReBAC 授权模型适配器（ADR-5 预留 OpenFGA 扩展口）。
 *
 * 未注册 [RebacEngineSpi] 实现 Bean 时 fail-closed 返回 DENY（`REBAC_PROVIDER_NOT_CONFIGURED`）。
 */
@Component
open class RebacAuthorizationModel(
    private val rebacSpiProvider: ObjectProvider<RebacEngineSpi>? = null
) : AuthorizationModel {

    override fun type(): AuthzModelTypeEnum = AuthzModelTypeEnum.REBAC

    override fun evaluate(request: AuthorizationRequest): AuthorizationDecision {
        val spi = runCatching { rebacSpiProvider?.ifAvailable }.getOrNull()
            ?: return AuthorizationDecision.deny(
                model = AuthzModelTypeEnum.REBAC,
                reason = "ReBAC 引擎适配器未配置（fail-closed）",
                reasonCode = "REBAC_PROVIDER_NOT_CONFIGURED"
            )

        val subjectKey = request.subject.userId?.let { "user:$it" } ?: "user:anonymous"
        val objectKey = "${request.resource.type}:${request.resource.uuid ?: "*"}"
        val allowed = spi.checkRelation(
            tenantId = request.tenantId,
            spaceId = request.spaceId,
            subjectKey = subjectKey,
            relation = request.action,
            objectKey = objectKey
        )
        return if (allowed) {
            AuthorizationDecision.permit(AuthzModelTypeEnum.REBAC, "ReBAC 关系图谱校验通过")
        } else {
            AuthorizationDecision.deny(
                model = AuthzModelTypeEnum.REBAC,
                reason = "ReBAC 关系图谱拒绝访问: $subjectKey -> ${request.action} -> $objectKey",
                reasonCode = "REBAC_RELATION_DENIED"
            )
        }
    }
}

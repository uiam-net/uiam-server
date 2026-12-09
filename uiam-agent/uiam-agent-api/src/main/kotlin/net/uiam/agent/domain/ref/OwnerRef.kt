package net.uiam.agent.domain.ref

import net.uiam.core.domain.ref.IdentityRef
import net.uiam.core.domain.ref.OrganizationRef

/**
 * Agent 归属引用（归属团队 + 归属用户，Ref 通用形态）。
 *
 * Agent 主体必须有明确归属：`team` 指向组织，`user` 指向身份（用户账号），
 * 均为 uuid 化 XxxRef 小对象，不暴露雪花 `Long` id。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class OwnerRef(
    val team: OrganizationRef? = null,
    val user: IdentityRef? = null,
)

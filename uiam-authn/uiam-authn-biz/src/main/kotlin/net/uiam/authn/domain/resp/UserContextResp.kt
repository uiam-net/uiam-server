package net.uiam.authn.domain.resp

import net.uiam.core.domain.ref.IdentityRef
import net.uiam.core.domain.ref.SpaceRef
import net.uiam.core.domain.ref.TenantRef

/**
 * 当前用户上下文（两级切换器 - 当前态）。
 *
 * 关联对象返回 Ref 小对象（uuid + 可读字段），不再暴露雪花 id。
 *
 * @author UIAM Team
 */
data class UserContextResp(
    val tenant: TenantRef,
    val space: SpaceRef,
    val identity: IdentityRef,
    /** 当前 membership 的 uuid（会话主键，切换上下文时定位用） */
    val membershipId: String,
)

package net.uiam.authn.domain.resp

/**
 * 用户可访问的租户（两级切换器 - 租户级）。
 *
 * @author UIAM Team
 */
data class UserTenantResp(
    /** 租户 uuid（对外唯一标识） */
    val uuid: String,
    val tenantCode: String,
    val tenantName: String,
    /** 是否为该 identity 的主租户（任一 membership.isPrimary） */
    val isPrimary: Boolean,
    /** FULL / READONLY（一期统一 FULL；二期按 member_type 判定，EXTERNAL → READONLY） */
    val accessLevel: String,
)

/**
 * 某租户下用户可访问的空间（两级切换器 - 空间级）。
 *
 * @author UIAM Team
 */
data class UserSpaceResp(
    /** 空间 uuid（对外唯一标识） */
    val uuid: String,
    val spaceCode: String,
    val spaceName: String,
    /** 是否为该租户下的主空间 */
    val isPrimary: Boolean,
)

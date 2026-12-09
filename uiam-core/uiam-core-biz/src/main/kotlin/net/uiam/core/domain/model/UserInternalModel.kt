package net.uiam.core.domain.model

import java.time.LocalDateTime

/**
 * 用户内部数据模型
 *
 * 与 UserResp 的区别：
 * - ID 类型为 String（适配 UUID）
 * - 包含组织 ID 和更新时间等内部字段
 * - 仅用于 biz 模块内部
 */
class UserInternalModel {
    var id: Long? = null
    var username: String? = null
    var nickname: String? = null
    var email: String? = null
    var phone: String? = null
    var tenantId: Long? = null
    var organizationId: Long? = null
    var status: Int? = null
    var createdAt: LocalDateTime? = null
    var updatedAt: LocalDateTime? = null
}

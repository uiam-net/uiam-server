package net.uiam.core.domain.entity

import java.time.OffsetDateTime

/**
 * 通知模板实体（邮件/短信/站内信内容模板，支持 ${var} 变量占位符）
 *
 * @author UIAM Team
 */
data class NotifyTemplateEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var spaceId: Long = 0,
    var code: String? = null,
    var name: String? = null,
    /** 渠道：email-邮件，sms-短信，inbox-站内信 */
    var channel: String = "inbox",
    var signature: String? = null,
    var title: String? = null,
    var content: String? = null,
    /** 变量定义（JSON 数组字符串） */
    var variables: String? = null,
    var description: String? = null,
    var locale: String = "zh-CN",
    var status: Int = 1,
    var createdBy: String? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedBy: String? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null
) {
    fun isActive(): Boolean = status == 1 && deletedAt == null
}

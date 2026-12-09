package net.uiam.authz.domain.entity

import java.time.OffsetDateTime

data class PermissionEntity(
    var id: Long? = null,

    var uuid: String? = null,

    var tenantId: Long? = null,

    var spaceId: Long? = null,

    var code: String? = null,

    var name: String? = null,

    var type: String? = "api",

    var category: String? = null,

    var parentId: Long? = null,

    var path: String? = null,

    var method: String? = null,

    var description: String? = null,

    var sortOrder: Int = 0,

    var status: Int = 1,

    var isSystem: Boolean = false,

    var deletedAt: OffsetDateTime? = null,

    var deletedBy: String? = null,

    var updatedBy: Long? = null,

    var createdAt: OffsetDateTime? = null,

    var updatedAt: OffsetDateTime? = null
) {
    companion object {
        const val TYPE_MENU = "menu"
        const val TYPE_BUTTON = "button"
        const val TYPE_API = "api"
        const val TYPE_DATA = "data"
        const val METHOD_ALL = "*"
        const val METHOD_GET = "GET"
        const val METHOD_POST = "POST"
        const val METHOD_PUT = "PUT"
        const val METHOD_DELETE = "DELETE"
    }

    fun isMenuPermission(): Boolean = TYPE_MENU == type
    fun isButtonPermission(): Boolean = TYPE_BUTTON == type
    fun isApiPermission(): Boolean = TYPE_API == type
    fun isDataPermission(): Boolean = TYPE_DATA == type
    fun isEnabled(): Boolean = status == 1 && deletedAt == null
    fun isDeleted(): Boolean = deletedAt != null
    fun canDelete(): Boolean = !isSystem
}

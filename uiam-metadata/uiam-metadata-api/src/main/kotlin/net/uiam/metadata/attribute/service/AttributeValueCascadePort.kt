package net.uiam.metadata.attribute.service

/**
 * 扩展属性值级联清理端口
 *
 * @description
 * metadata 域不依赖 core-biz（依赖方向：core-biz → metadata-biz），
 * 而属性删除需要清理 identity_memberships.extensions 中的存量值 token（core 域能力）。
 * 该端口由 core-biz 提供适配实现（启动装配时注入），metadata 侧仅面向接口。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
interface AttributeValueCascadePort {

    /**
     * 清理指定字段 token 在全部成员行上的存量值
     *
     * @param token 存储键（f_<字段雪花id>，来自 AttributeEntity.storageToken()）
     */
    fun clearValuesForToken(tenantId: Long, spaceId: Long, token: String)
}

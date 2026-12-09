package net.uiam.authn.service

import net.uiam.authn.domain.resp.ApplicationSpaceResp
import net.uiam.core.domain.resp.SpaceResp
import java.time.OffsetDateTime

/**
 * 应用-空间关联 Service
 *
 * @author UIAM Team
 */
interface IApplicationSpaceService {

    /**
     * 授权应用访问空间
     *
     * @param applicationId 应用ID
     * @param spaceId 空间ID
     * @param permissions 权限列表
     * @param createdBy 创建人ID
     * @param expiresAt 过期时间（null表示永不过期）
     * @return 创建的关联记录
     */
    fun grantAccess(
        applicationId: String,
        spaceId: String,
        permissions: List<String>? = null,
        createdBy: Long? = null,
        expiresAt: OffsetDateTime? = null
    ): ApplicationSpaceResp

    /**
     * 撤销应用对空间的访问权限
     *
     * @param applicationId 应用ID
     * @param spaceId 空间ID
     */
    fun revokeAccess(applicationId: String, spaceId: String)

    /**
     * 获取应用可以访问的所有空间
     *
     * @param applicationId 应用ID
     * @return 空间列表
     */
    fun getAccessibleSpaces(applicationId: String): List<SpaceResp>

    /**
     * 获取可以访问指定空间的所有应用ID
     *
     * @param spaceId 空间ID
     * @return 应用ID列表
     */
    fun getAuthorizedApplications(spaceId: String): List<String>

    /**
     * 检查应用是否有权限访问空间
     *
     * @param applicationId 应用ID
     * @param spaceId 空间ID
     * @return 是否有访问权限
     */
    fun hasAccess(applicationId: String, spaceId: String): Boolean

    /**
     * 获取应用在空间中的权限
     *
     * @param applicationId 应用ID
     * @param spaceId 空间ID
     * @return 权限列表
     */
    fun getPermissions(applicationId: String, spaceId: String): List<String>

    /**
     * 更新应用在空间中的权限
     *
     * @param applicationId 应用ID
     * @param spaceId 空间ID
     * @param permissions 新的权限列表
     */
    fun updatePermissions(applicationId: String, spaceId: String, permissions: List<String>)

    /**
     * 批量授权应用访问多个空间
     *
     * @param applicationId 应用ID
     * @param spaceIds 空间ID列表
     * @param createdBy 创建人ID
     */
    fun batchGrantAccess(
        applicationId: String,
        spaceIds: List<String>,
        permissions: List<String>? = null,
        createdBy: Long? = null
    )

    /**
     * 撤销应用的所有空间访问权限
     *
     * @param applicationId 应用ID
     */
    fun revokeAllAccess(applicationId: String)

    /**
     * 清理过期授权
     *
     * @return 清理的记录数
     */
    fun cleanExpiredGrants(): Int
}

package net.uiam.authn.service

import net.uiam.authn.domain.entity.ApplicationKeyEntity
import java.time.Instant

/**
 * 应用密钥内部服务接口（biz 层内部使用）
 *
 * 功能：
 * - 密钥 CRUD 操作
 * - 密钥对生成
 * - 密钥查询
 *
 * @author UIAM Team
 */
interface IApplicationKeyInternalService {

    /** 保存密钥 */
    fun save(key: ApplicationKeyEntity): Boolean

    /** 批量保存密钥 */
    fun saveAll(keys: List<ApplicationKeyEntity>): Boolean

    /** 根据 ID 软删除密钥 */
    fun deleteById(id: Long): Boolean

    /** 批量软删除密钥 */
    fun deleteAllByIds(ids: List<Long>): Boolean

    /** 根据 app_id 和 kid 查询密钥 */
    fun findByAppIdAndKid(appId: Long, kid: String): ApplicationKeyEntity?

    /** 为应用生成初始密钥对 */
    fun generateInitialKey(appId: Long): ApplicationKeyEntity

    /** 查询应用的当前激活密钥（Entity 版本） */
    fun findActiveKeyEntity(appId: Long): ApplicationKeyEntity?
}
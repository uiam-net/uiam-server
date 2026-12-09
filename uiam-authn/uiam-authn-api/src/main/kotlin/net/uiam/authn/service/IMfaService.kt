package net.uiam.authn.service

import net.uiam.authn.domain.enums.MfaTypeEnum
import net.uiam.authn.domain.resp.MfaFactorResp
import net.uiam.authn.domain.resp.MfaVerifyResp
import net.uiam.authn.domain.resp.SendCodeResp
import net.uiam.authn.domain.resp.TotpSetupResp

/**
 * MFA服务接口
 *
 * 提供多因素认证相关功能：
 * - TOTP密钥生成与验证
 * - SMS/Email验证码发送
 * - MFA启用/禁用管理
 * - MFA验证流程
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
interface IMfaService {

    // ========== TOTP相关 ==========

    /**
     * 生成TOTP密钥
     *
     * @param userId 用户ID
     * @param issuer 颁发者（通常为应用名称）
     * @return TOTP密钥（Base32编码）
     */
    fun generateTotpSecret(userId: Long, issuer: String = "UIAM"): String

    /**
     * 验证TOTP验证码
     *
     * @param userId 用户ID
     * @param code 6位验证码
     * @return 是否验证成功
     */
    fun verifyTotpCode(userId: Long, code: String): Boolean

    /**
     * 生成TOTP QR码URL（用于扫码绑定）
     *
     * @param userId 用户ID
     * @param secret TOTP密钥
     * @param issuer 颁发者
     * @param account 账户名
     * @return QR码URL（otpauth://格式）
     */
    fun generateTotpQrCodeUrl(
        userId: Long,
        secret: String,
        issuer: String,
        account: String
    ): String

    // ========== SMS/Email验证码相关 ==========

    /**
     * 发送SMS验证码
     *
     * @param userId 用户ID
     * @param phoneNumber 手机号
     * @return 发送结果
     */
    fun sendSmsCode(userId: Long, phoneNumber: String): SendCodeResp

    /**
     * 发送Email验证码
     *
     * @param userId 用户ID
     * @param email 邮箱地址
     * @return 发送结果
     */
    fun sendEmailCode(userId: Long, email: String): SendCodeResp

    /**
     * 验证SMS/Email验证码
     *
     * @param userId 用户ID
     * @param code 验证码
     * @param type MFA类型（SMS或EMAIL）
     * @return 是否验证成功
     */
    fun verifyCode(userId: Long, code: String, type: MfaTypeEnum): Boolean

    // ========== MFA凭证管理 ==========

    /**
     * 禁用MFA
     *
     * @param userId 用户ID
     * @param mfaId MFA凭证ID（可选，如果不指定则禁用所有）
     */
    fun disableMfa(userId: Long, mfaId: String? = null)

    /**
     * 验证MFA是否已设置
     *
     * @param userId 用户ID
     * @return 是否已设置MFA
     */
    fun isMfaEnabled(userId: Long): Boolean

    /**
     * 验证MFA码（通用方法）
     *
     * @param userId 用户ID
     * @param code 验证码
     * @return 验证结果
     */
    fun verifyMfaCode(userId: Long, code: String): MfaVerifyResp

    /**
     * 更新MFA最后使用时间
     *
     * @param userId 用户ID
     * @param mfaId MFA凭证ID
     */
    fun updateLastUsedTime(userId: Long, mfaId: String)

    /**
     * 列出用户已启用的 MFA factor（用户自助因子清单）
     *
     * 复用 [getUserMfaCredentials] 的同一存储读路径（securityStore.listAllMfaByUserId），
     * 仅保留已启用且已验证的凭证——待激活的 setup 行与临时验证码不在此列。
     *
     * @param userId 用户ID（membership 内部 id）
     * @return 已启用因子列表（uuid + 类型 + 绑定/最近使用时间）
     */
    fun listFactors(userId: Long): List<MfaFactorResp>

    // ========== MFA Enrollment（设置-激活两步流） ==========

    /**
     * TOTP 设置：生成 secret + qrCodeUrl，落库一条 pending 凭证（isVerified=false）。
     *
     * 调用方把返回的 `secret` / `qrCodeUrl` 给用户录入验证器 App，
     * 再用 App 生成的 6 位 code 调 [activateTotp] 完成绑定。
     *
     * @param userId 用户ID（membership 内部 id）
     * @param issuer TOTP 颁发者（显示在验证器 App 中）
     * @param account TOTP 账户名（显示在验证器 App 中，通常为 username）
     * @return 含 credentialId / secret / qrCodeUrl
     */
    fun setupTotp(userId: Long, issuer: String, account: String): TotpSetupResp

    /**
     * TOTP 激活：用 [setupTotp] 返回的 credentialId 定位 pending 凭证，
     * 校验 code 后把 isVerified 翻转为 true。
     *
     * @param userId 用户ID
     * @param credentialId pending 凭证的 uuid
     * @param code 验证器当前显示的 6 位 code
     * @return true 表示激活成功；code 错误时 throwError(MFA_CODE_INVALID)
     */
    fun activateTotp(userId: Long, credentialId: String, code: String): Boolean

    /**
     * SMS 激活：用先前 [sendSmsCode] 发到 `phoneNumber` 的 code 完成绑定。
     *
     * 内部会：
     * 1. 用 [verifyCode] 校验临时 SMS 凭证的 code
     * 2. 通过后新建一条正式 SMS MFA 凭证（secret=phone）
     * 3. 删除临时验证码凭证
     *
     * @param userId 用户ID
     * @param phoneNumber 手机号（必须与 sendSmsCode 时一致）
     * @param code 短信收到的验证码
     * @return true 表示激活成功；code 错误时 throwError(MFA_CODE_INVALID)
     */
    fun activateSms(userId: Long, phoneNumber: String, code: String): Boolean

    /**
     * 删除指定 MFA factor。
     *
     * 等价于 [disableMfa]，但语义上对外暴露为"删除"（用户视角）。
     *
     * @param userId 用户ID
     * @param factorId 凭证 uuid
     * @return true 表示删除成功；factor 不存在或归属其他用户时返回 false
     */
    fun removeFactor(userId: Long, factorId: String): Boolean

    /**
     * 生成备份恢复码（integration-scenarios 073）：全量替换语义，
     * 库中只存哈希，明文仅当次响应返回一次（启用 MFA 后调用）。
     */
    fun generateBackupCodes(userId: Long): List<String>

    /** 校验并消费备份码（一次性）：成功即作废该码 */
    fun verifyBackupCode(userId: Long, code: String): Boolean

    /** 剩余备份码数量（查询面回显） */
    fun countBackupCodes(userId: Long): Int
}

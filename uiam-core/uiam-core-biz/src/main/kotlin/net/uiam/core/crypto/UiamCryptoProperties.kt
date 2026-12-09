package net.uiam.core.crypto

import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.stereotype.Component

/**
 * {@code uiam.crypto.*} 装配属性。
 *
 * 仓库内不新增任何 yml 条目：Spring relaxed binding 使环境变量
 * {@code UIAM_CRYPTO_MASTER_KEY} 直接落到 {@code uiam.crypto.master-key}，
 * {@code UIAM_CRYPTO_BLIND_INDEX_KEY} 落到 {@code uiam.crypto.blind-index-key}，
 * 明文永不进 yml（守门口径：git grep -i "master.key" -- '*.yml' 零命中，通用形态）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Component
@ConfigurationProperties(prefix = "uiam.crypto")
data class UiamCryptoProperties(
    /**
     * Base64 编码的 32 字节 AES-256 主密钥。
     * 经环境变量 {@code UIAM_CRYPTO_MASTER_KEY} 注入，禁止写入任何 yml/properties；
     * 默认空串 = 未配置，装配守卫拒绝启动（uiam 口径：不等首次用钥，见 [UiamCryptoConfiguration]）。
     */
    var masterKey: String = "",

    /**
     * Base64 编码的 32 字节 HMAC-SHA256 盲索引 pepper。<b>独立于 [masterKey]</b>——
     * 加密主密钥泄露面（可逆解密）与盲索引 pepper 泄露面（字典穷举还原）不同，分离使
     * 「轮换/收紧」互不牵连，pepper 永不参与解密。经环境变量
     * {@code UIAM_CRYPTO_BLIND_INDEX_KEY} 注入，禁止写入任何 yml/properties。
     * 换 pepper = 全部 {@code *_idx} 列作废，须重算重填。
     */
    var blindIndexKey: String = "",
)

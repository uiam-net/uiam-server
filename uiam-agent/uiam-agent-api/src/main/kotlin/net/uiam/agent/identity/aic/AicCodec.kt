package net.uiam.agent.identity.aic

/**
 * AIC 类型：本体（Class）或实体（Instance）。
 *
 * 依据 ACPs-spec-AIC v02.01 / GB/Z 185.2：
 * - [ONTOLOGY]：智能体本体（程序包），身份码第 9 级实体序列号为 `0`；
 * - [ENTITY]：智能体实体（运行实例），第 9 级为非零序列号。
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
enum class AicType {
    ONTOLOGY,
    ENTITY
}

/**
 * 解析后的 AIC 结构（10 级码段）。
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
data class ParsedAic(
    /** 身份码前缀（L1–L4，如 `1.2.156.3088`） */
    val prefix: String,
    /** L5 身份码版本号 */
    val version: String,
    /** L6 智能体注册服务商（ARSP）序号 */
    val arspCode: String,
    /** L7 智能体供应商序号 */
    val providerCode: String,
    /** L8 智能体本体序列号 */
    val ontologySerial: String,
    /** L9 智能体实体序列号（本体为 `0`） */
    val entitySerial: String,
    /** L10 校验码（Base36，4 位） */
    val checksum: String,
    /** 本体 / 实体判定 */
    val type: AicType
)

/**
 * 结构校验结果。
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
sealed interface AicStructureResult {

    /** 结构合法 */
    data class Valid(val aic: ParsedAic) : AicStructureResult

    /** 结构非法，[reason] 说明原因 */
    data class Invalid(val reason: String) : AicStructureResult
}

/**
 * 智能体身份码（Agent Identity Code，AIC）解析与校验工具。
 *
 * 依据 GB/Z 185.2-2026《人工智能 智能体互联 第 2 部分：身份码》及
 * ACPs-spec-AIC v02.01：AIC 为 10 级、`.` 分隔的 OID 串，
 * 字符集 `0-9`/`A-Z`（大小写不敏感，推荐大写）：
 *
 * ```
 * 1.2.156.3088.1.1.34C2.478BDF.3GF546.0JU4
 * └─ 前缀 ──┘  │  │   │      │      │   └ L10 校验码（Base36×4）
 *              │  │   │      │      └ L9 实体序列号（本体=0，≤9 位）
 *              │  │   │      └ L8 本体序列号（≤9 位）
 *              │  │   └ L7 供应商序号（≤6 位）
 *              │  └ L6 ARSP 序号（≤6 位）
 *              └ L5 版本号（1 位）
 * ```
 *
 * 校验码 = CRC-16/CCITT-FALSE(L1–L9 大写 ASCII + ARSP 私有盐值) 转 Base36。
 * **盐值由 ARSP 内部维护**，因此无盐值方只能做结构校验（[validateStructure]），
 * 完整验真须由持有盐值方（或 ARSP 在线服务）执行（[verifyChecksum]）。
 *
 * 纯函数、零依赖，可直接在任意模块复用。
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
object AicCodec {

    /** 智能体互联专属 OID 节点（L1–L4 固定前缀） */
    const val STANDARD_PREFIX = "1.2.156.3088"

    /** 总级数（前缀 4 级 + 内容 6 级） */
    private const val TOTAL_LEVELS = 10

    /** 校验码 Base36 固定长度 */
    private const val CHECKSUM_LENGTH = 4

    /** 校验码原值上界（16 位 CRC） */
    private const val CHECKSUM_MAX_VALUE = 0xFFFF

    private val BASE36_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

    /** 码段字符集：数字 + 大写字母 */
    private val SEGMENT_PATTERN = Regex("^[0-9A-Z]+$")

    /** 整串字符集：码段 + `.` 分隔符 */
    private val DATA_CODE_PATTERN = Regex("^[0-9A-Z]+(\\.[0-9A-Z]+)*$")

    // ========== 规范化与结构校验 ==========

    /**
     * 规范化：去首尾空白、统一大写（规范允许小写，推荐大写存储）。
     */
    fun normalize(raw: String): String = raw.trim().uppercase()

    /**
     * 结构校验：级数、前缀白名单、各级字符集与长度、校验码值域。
     *
     * @param raw 原始输入
     * @param allowedPrefixes 允许的 OID 前缀（默认仅 [STANDARD_PREFIX]）
     */
    fun validateStructure(
        raw: String,
        allowedPrefixes: Set<String> = setOf(STANDARD_PREFIX)
    ): AicStructureResult {
        val normalized = normalize(raw)
        if (normalized.isEmpty()) {
            return AicStructureResult.Invalid("身份码为空")
        }
        val parts = normalized.split(".")
        if (parts.size != TOTAL_LEVELS) {
            return AicStructureResult.Invalid("身份码应为 $TOTAL_LEVELS 级，实际 ${parts.size} 级")
        }
        if (parts.any { !SEGMENT_PATTERN.matches(it) }) {
            return AicStructureResult.Invalid("码段含非法字符（仅允许 0-9/A-Z）")
        }
        val prefix = parts.subList(0, 4).joinToString(".")
        if (prefix !in allowedPrefixes) {
            return AicStructureResult.Invalid("身份码前缀 $prefix 不在允许列表")
        }
        val version = parts[4]
        val arsp = parts[5]
        val provider = parts[6]
        val ontology = parts[7]
        val entity = parts[8]
        val checksum = parts[9]
        if (version.length != 1) {
            return AicStructureResult.Invalid("L5 版本号应为 1 位，实际 ${version.length} 位")
        }
        if (arsp.length !in 1..6) {
            return AicStructureResult.Invalid("L6 注册服务商序号长度应在 1~6 位")
        }
        if (provider.length !in 1..6) {
            return AicStructureResult.Invalid("L7 供应商序号长度应在 1~6 位")
        }
        if (ontology.length !in 1..9) {
            return AicStructureResult.Invalid("L8 本体序列号长度应在 1~9 位")
        }
        if (entity.length !in 1..9) {
            return AicStructureResult.Invalid("L9 实体序列号长度应在 1~9 位")
        }
        if (checksum.length != CHECKSUM_LENGTH) {
            return AicStructureResult.Invalid("L10 校验码应为 $CHECKSUM_LENGTH 位，实际 ${checksum.length} 位")
        }
        val checksumValue = fromBase36(checksum)
        if (checksumValue == null || checksumValue > CHECKSUM_MAX_VALUE) {
            return AicStructureResult.Invalid("L10 校验码超出 16 位值域（0000~1EKF）")
        }
        return AicStructureResult.Valid(
            ParsedAic(
                prefix = prefix,
                version = version,
                arspCode = arsp,
                providerCode = provider,
                ontologySerial = ontology,
                entitySerial = entity,
                checksum = checksum,
                type = if (entity == "0") AicType.ONTOLOGY else AicType.ENTITY
            )
        )
    }

    // ========== 校验码（需 ARSP 盐值） ==========

    /**
     * 计算校验码：数据码（L1–L9，含 `.`，大写）ASCII 字节 + 盐值 →
     * CRC-16/CCITT-FALSE → Base36 四位。
     *
     * @return 规范输入返回校验码；含非法字符返回 null
     */
    fun computeChecksum(dataCode: String, salt: ByteArray): String? {
        val normalized = normalize(dataCode)
        if (!DATA_CODE_PATTERN.matches(normalized)) {
            return null
        }
        val crc = crc16CcittFalse(normalized.toByteArray(Charsets.US_ASCII) + salt)
        return toBase36(crc)
    }

    /**
     * 校验完整身份码的校验码（末级为校验码，其余为数据码）。
     *
     * @return true/false；输入含非法字符或级数不足时为 null（无法计算）
     */
    fun verifyChecksum(raw: String, salt: ByteArray): Boolean? {
        val normalized = normalize(raw)
        if (!DATA_CODE_PATTERN.matches(normalized)) {
            return null
        }
        val lastDot = normalized.lastIndexOf('.')
        if (lastDot <= 0) {
            return null
        }
        val dataCode = normalized.substring(0, lastDot)
        val checksum = normalized.substring(lastDot + 1)
        return computeChecksum(dataCode, salt) == checksum
    }

    // ========== Base36 编解码 ==========

    /**
     * Base36 编码为固定 4 位（左补 0）。
     *
     * @throws IllegalArgumentException 值超出 CRC 值域
     */
    fun toBase36(value: Int): String {
        require(value in 0..CHECKSUM_MAX_VALUE) { "值 $value 超出 16 位 CRC 值域" }
        var remainder = value
        var result = ""
        if (remainder == 0) {
            result = "0"
        }
        while (remainder > 0) {
            result = BASE36_ALPHABET[remainder % 36] + result
            remainder /= 36
        }
        return result.padStart(CHECKSUM_LENGTH, '0')
    }

    /**
     * Base36 解码；非法字符返回 null。
     */
    fun fromBase36(text: String): Long? {
        if (text.isEmpty()) {
            return null
        }
        var value = 0L
        for (char in text) {
            val digit = BASE36_ALPHABET.indexOf(char)
            if (digit < 0) {
                return null
            }
            value = value * 36 + digit
        }
        return value
    }

    // ========== CRC-16/CCITT-FALSE ==========

    /**
     * CRC-16/CCITT-FALSE：多项式 0x1021，初值 0xFFFF，不反射，不异或输出。
     */
    private fun crc16CcittFalse(bytes: ByteArray): Int {
        var crc = 0xFFFF
        for (byte in bytes) {
            crc = crc xor ((byte.toInt() and 0xFF) shl 8)
            repeat(8) {
                crc = if (crc and 0x8000 != 0) {
                    ((crc shl 1) xor 0x1021) and 0xFFFF
                } else {
                    (crc shl 1) and 0xFFFF
                }
            }
        }
        return crc
    }
}

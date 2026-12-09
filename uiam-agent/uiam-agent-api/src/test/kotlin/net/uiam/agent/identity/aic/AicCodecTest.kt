package net.uiam.agent.identity.aic

import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test

/**
 * [AicCodec] 单元测试。
 *
 * 校验码测试向量取自 ACPs-spec-AIC v02.01 §4：
 * 数据码 `1.2.156.3088.1.1.34C2.478BDF.3GF546` + 盐值 `0x12 0x34`
 * → CRC-16/CCITT-FALSE = 0x646C → Base36 = `0JU4`。
 * （向量已用独立参考实现复算确认。）
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
@DisplayName("AicCodec - 智能体身份码解析与校验")
class AicCodecTest {

    private val specDataCode = "1.2.156.3088.1.1.34C2.478BDF.3GF546"
    private val specSalt = byteArrayOf(0x12, 0x34)

    @Nested
    @DisplayName("校验码计算（CRC-16/CCITT-FALSE + Base36）")
    inner class Checksum {

        @Test
        fun `规范示例数据码加盐后校验码为 0JU4`() {
            assertEquals("0JU4", AicCodec.computeChecksum(specDataCode, specSalt))
        }

        @Test
        fun `校验码原值 0x646C 编码为四位 Base36`() {
            assertEquals("0JU4", AicCodec.toBase36(0x646C))
        }

        @Test
        fun `零值左补零为 0000`() {
            assertEquals("0000", AicCodec.toBase36(0))
        }

        @Test
        fun `最大值 0xFFFF 编码为 1EKF`() {
            assertEquals("1EKF", AicCodec.toBase36(0xFFFF))
        }

        @Test
        fun `完整身份码校验码验证通过`() {
            val aic = "$specDataCode.0JU4"
            assertTrue(AicCodec.verifyChecksum(aic, specSalt) == true)
        }

        @Test
        fun `篡改校验码后验证失败`() {
            val aic = "$specDataCode.0JU5"
            assertTrue(AicCodec.verifyChecksum(aic, specSalt) == false)
        }

        @Test
        fun `篡改数据码后验证失败`() {
            val aic = "1.2.156.3088.1.1.34C2.478BD0.3GF546.0JU4"
            assertTrue(AicCodec.verifyChecksum(aic, specSalt) == false)
        }

        @Test
        fun `小写输入与盐值字节序参与计算`() {
            // 字母统一大写后计算，小写输入应与规范向量等价
            assertEquals("0JU4", AicCodec.computeChecksum(specDataCode.lowercase(), specSalt))
        }

        @Test
        fun `非法字符的数据码返回 null`() {
            assertNull(AicCodec.computeChecksum("1.2.156.3088.1.1.34C2.478BDF.3GF54*", specSalt))
        }

        @Test
        fun `结构非法的身份码校验码返回 null`() {
            assertNull(AicCodec.verifyChecksum("not-an-aic", specSalt))
        }
    }

    @Nested
    @DisplayName("结构校验（10 级 OID）")
    inner class Structure {

        @Test
        fun `规范示例通过结构校验并解析出各级码段`() {
            val result = AicCodec.validateStructure("$specDataCode.0JU4")
            val valid = assertIs<AicStructureResult.Valid>(result)
            val aic = valid.aic
            assertEquals("1.2.156.3088", aic.prefix)
            assertEquals("1", aic.version)
            assertEquals("1", aic.arspCode)
            assertEquals("34C2", aic.providerCode)
            assertEquals("478BDF", aic.ontologySerial)
            assertEquals("3GF546", aic.entitySerial)
            assertEquals("0JU4", aic.checksum)
            assertEquals(AicType.ENTITY, aic.type)
        }

        @Test
        fun `实体序列号为 0 判定为本体`() {
            val result = AicCodec.validateStructure("1.2.156.3088.1.1.34C2.478BDF.0.1EKF")
            val valid = assertIs<AicStructureResult.Valid>(result)
            assertEquals(AicType.ONTOLOGY, valid.aic.type)
        }

        @Test
        fun `小写输入规范化为大写后通过`() {
            val result = AicCodec.validateStructure("1.2.156.3088.1.1.34c2.478bdf.0.1ekf")
            assertIs<AicStructureResult.Valid>(result)
        }

        @Test
        fun `前后空白被去除`() {
            val result = AicCodec.validateStructure("  $specDataCode.0JU4 ")
            assertIs<AicStructureResult.Valid>(result)
        }

        @Test
        fun `级数不足被拒绝`() {
            assertIs<AicStructureResult.Invalid>(AicCodec.validateStructure("1.2.156.3088.1.1.34C2.478BDF"))
        }

        @Test
        fun `级数超出被拒绝`() {
            val aic = "$specDataCode.0JU4.X"
            assertIs<AicStructureResult.Invalid>(AicCodec.validateStructure(aic))
        }

        @Test
        fun `前缀不属于智能体互联节点被拒绝`() {
            val aic = "1.2.156.9999.1.1.34C2.478BDF.3GF546.0JU4"
            assertIs<AicStructureResult.Invalid>(AicCodec.validateStructure(aic))
        }

        @Test
        fun `版本号超过 1 位被拒绝`() {
            val aic = "1.2.156.3088.10.1.34C2.478BDF.3GF546.0JU4"
            assertIs<AicStructureResult.Invalid>(AicCodec.validateStructure(aic))
        }

        @Test
        fun `注册服务商序号超过 6 位被拒绝`() {
            val aic = "1.2.156.3088.1.1234567.34C2.478BDF.3GF546.0JU4"
            assertIs<AicStructureResult.Invalid>(AicCodec.validateStructure(aic))
        }

        @Test
        fun `本体序列号超过 9 位被拒绝`() {
            val aic = "1.2.156.3088.1.1.34C2.1234567890.3GF546.0JU4"
            assertIs<AicStructureResult.Invalid>(AicCodec.validateStructure(aic))
        }

        @Test
        fun `校验码必须恰为 4 位`() {
            assertIs<AicStructureResult.Invalid>(
                AicCodec.validateStructure("1.2.156.3088.1.1.34C2.478BDF.3GF546.0JU")
            )
            assertIs<AicStructureResult.Invalid>(
                AicCodec.validateStructure("1.2.156.3088.1.1.34C2.478BDF.3GF546.00JU4")
            )
        }

        @Test
        fun `校验码超出 16 位值域被拒绝`() {
            // ZZZZ = 1679615 > 0xFFFF，超出 0000~1EKF 取值范围
            assertIs<AicStructureResult.Invalid>(
                AicCodec.validateStructure("1.2.156.3088.1.1.34C2.478BDF.3GF546.ZZZZ")
            )
        }

        @Test
        fun `非法字符被拒绝`() {
            assertIs<AicStructureResult.Invalid>(
                AicCodec.validateStructure("1.2.156.3088.1.1.34C-2.478BDF.3GF546.0JU4")
            )
        }

        @Test
        fun `空串与空码段被拒绝`() {
            assertIs<AicStructureResult.Invalid>(AicCodec.validateStructure(""))
            assertIs<AicStructureResult.Invalid>(AicCodec.validateStructure("1.2.156.3088..1.34C2.478BDF.3GF546.0JU4"))
        }

        @Test
        fun `无效结果携带原因`() {
            val result = AicCodec.validateStructure("garbage")
            val invalid = assertIs<AicStructureResult.Invalid>(result)
            assertFalse(invalid.reason.isBlank())
        }
    }
}

package net.uiam.core.domain.enums

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * 错误码分段守卫（REST 标准 R2 §八.4）：
 * - 5 位 = HTTP 状态三位 + 业务子码两位（40101 = 401 + 01），SUCCESS(0) 豁免；
 * - 全表无撞号；
 * - 旧类别制码兼容窗口：fromCode 先查新码、兜底旧码。
 */
class ErrorCodeSegmentGuardTest {

    @Test
    fun `every error code is http status times 100 plus two digit subcode`() {
        val broken = ErrorCodeEnum.entries
            .filter { it != ErrorCodeEnum.SUCCESS }
            .filter { it.code / 100 != it.httpStatus || it.code % 100 !in 1..99 }
        assertTrue(broken.isEmpty(), "违反分段规则: ${broken.map { "${it.name}=${it.code}(http=${it.httpStatus})" }}")
    }

    @Test
    fun `codes are unique`() {
        val dup = ErrorCodeEnum.entries.groupBy { it.code }.filterValues { it.size > 1 }
        assertTrue(dup.isEmpty(), "撞号: $dup")
    }

    @Test
    fun `http statuses stay within the standard palette`() {
        val allowed = setOf(200, 400, 401, 403, 404, 405, 409, 423, 429, 500, 501, 502, 503)
        val broken = ErrorCodeEnum.entries.filter { it.httpStatus !in allowed }
        assertTrue(broken.isEmpty(), "非标准 HTTP 状态: ${broken.map { "${it.name}=${it.httpStatus}" }}")
    }

    @Test
    fun `fromCode resolves new codes and legacy codes`() {
        // 新码（重分段后：HTTP 三位 + 子码两位）
        assertEquals(ErrorCodeEnum.AUTHENTICATION_FAILED, ErrorCodeEnum.fromCode(40101))
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER, ErrorCodeEnum.fromCode(40021))
        assertEquals(ErrorCodeEnum.TENANT_MISMATCH, ErrorCodeEnum.fromCode(40315))
        assertEquals(ErrorCodeEnum.SYSTEM_ERROR, ErrorCodeEnum.fromCode(50001))
        // 旧类别制码（兼容窗口；与新码撞号的旧码按新码解析，见 LEGACY_CODES 注释）
        assertEquals(ErrorCodeEnum.AUTHENTICATION_FAILED, ErrorCodeEnum.fromCode(10001))
        assertEquals(ErrorCodeEnum.TENANT_NOT_FOUND, ErrorCodeEnum.fromCode(30004))
        // 未知
        assertNull(ErrorCodeEnum.fromCode(99999))
    }
}

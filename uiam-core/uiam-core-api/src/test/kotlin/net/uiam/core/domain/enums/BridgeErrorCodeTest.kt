package net.uiam.core.domain.enums

import org.junit.jupiter.api.Test
import kotlin.test.assertEquals

/**
 * 桥接域错误码契约测试（legacy ERP sidecar bridge）。
 *
 * 锁住三件事：
 * 1. 8 个桥接错误码的 5 位数值（HTTP 三位 + 业务子码两位）与其 httpStatus 一致；
 * 2. 全表数值码唯一（撞号会让 fromCode 解析到错误枚举）；
 * 3. problem wire code = 枚举名小写（R6 problem+json 唯一业务判别键）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class BridgeErrorCodeTest {

    @Test
    fun `bridge error codes carry their http status`() {
        assertEquals(40319, ErrorCodeEnum.BRIDGE_SOURCE_FORBIDDEN.code)
        assertEquals(403, ErrorCodeEnum.BRIDGE_SOURCE_FORBIDDEN.httpStatus)

        assertEquals(40440, ErrorCodeEnum.IDENTITY_SOURCE_NOT_FOUND.code)
        assertEquals(404, ErrorCodeEnum.IDENTITY_SOURCE_NOT_FOUND.httpStatus)

        assertEquals(40441, ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND.code)
        assertEquals(404, ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND.httpStatus)

        assertEquals(40929, ErrorCodeEnum.SOURCE_MANAGED_READONLY.code)
        assertEquals(409, ErrorCodeEnum.SOURCE_MANAGED_READONLY.httpStatus)

        assertEquals(40930, ErrorCodeEnum.SOVEREIGNTY_ALREADY_UIAM_MASTER.code)
        assertEquals(409, ErrorCodeEnum.SOVEREIGNTY_ALREADY_UIAM_MASTER.httpStatus)

        assertEquals(40931, ErrorCodeEnum.SOVEREIGNTY_TRANSITION_INVALID.code)
        assertEquals(409, ErrorCodeEnum.SOVEREIGNTY_TRANSITION_INVALID.httpStatus)

        assertEquals(40932, ErrorCodeEnum.SOVEREIGNTY_CLAIM_NOT_ALLOWED.code)
        assertEquals(409, ErrorCodeEnum.SOVEREIGNTY_CLAIM_NOT_ALLOWED.httpStatus)

        assertEquals(50302, ErrorCodeEnum.IDENTITY_SOURCE_UNREACHABLE.code)
        assertEquals(503, ErrorCodeEnum.IDENTITY_SOURCE_UNREACHABLE.httpStatus)
    }

    @Test
    fun `numeric codes stay unique`() {
        val codes = ErrorCodeEnum.entries.map { it.code }
        assertEquals(codes.size, codes.toSet().size, "数值码撞号会让 fromCode 解析到错误枚举")
    }

    @Test
    fun `problem code is the lowercased enum name`() {
        assertEquals("source_managed_readonly", ErrorCodeEnum.SOURCE_MANAGED_READONLY.problemCode)
        assertEquals("identity_source_not_found", ErrorCodeEnum.IDENTITY_SOURCE_NOT_FOUND.problemCode)
        assertEquals("bridge_source_forbidden", ErrorCodeEnum.BRIDGE_SOURCE_FORBIDDEN.problemCode)
        assertEquals("external_mapping_not_found", ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND.problemCode)
        assertEquals("sovereignty_already_uiam_master", ErrorCodeEnum.SOVEREIGNTY_ALREADY_UIAM_MASTER.problemCode)
        assertEquals("sovereignty_transition_invalid", ErrorCodeEnum.SOVEREIGNTY_TRANSITION_INVALID.problemCode)
        assertEquals("sovereignty_claim_not_allowed", ErrorCodeEnum.SOVEREIGNTY_CLAIM_NOT_ALLOWED.problemCode)
        assertEquals("identity_source_unreachable", ErrorCodeEnum.IDENTITY_SOURCE_UNREACHABLE.problemCode)
    }
}

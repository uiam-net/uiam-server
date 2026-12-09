package net.uiam.server.contract

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.core.domain.enums.ErrorCodeEnum

/**
 * 错误码唯一性守卫（对齐 spec I.3.2 / M.1）。
 *
 * 历史缺陷：40906（RESOURCE_ALREADY_EXISTS / NO_TENANT_MEMBERSHIP）与
 * 40907（USER_ALREADY_EXISTS / MULTIPLE_TENANTS）双定义。本守卫保证全枚举
 * code 永不撞号，新增枚举值前先跑本测试选段位。
 */
class ErrorCodeEnumUniqueCodeTest {

    @Test
    fun `error codes must be unique across the whole enum`() {
        val duplicated = ErrorCodeEnum.entries
            .groupBy { it.code }
            .filterValues { it.size > 1 }

        assertTrue(duplicated.isEmpty()) {
            "错误码撞号: " + duplicated.entries.joinToString(", ") { (code, enums) ->
                "$code -> " + enums.joinToString("/") { it.name }
            }
        }
    }
}

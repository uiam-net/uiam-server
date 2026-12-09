package net.uiam.core.domain.validator

import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import net.uiam.core.domain.entity.TenantEntity
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * 租户验证器测试
 *
 * 测试租户数据验证逻辑：
 * - 代码格式验证
 * - 名称验证
 * - 过期时间验证
 * - 标签验证
 *
 * @author UIAM Team
 */
@DisplayName("租户验证器测试")
class TenantValidatorTest {

    private lateinit var validator: TenantValidator

    @BeforeEach
    fun setup() {
        validator = TenantValidator()
    }

    @Test
    @DisplayName("验证有效的租户代码")
    fun testValidTenantCode() {
        val result = validator.validateForCreate(
            TenantEntity(
                code = "valid_code",
                name = "Test Tenant"
            )
        )

        assertTrue(result.isValid)
        assertEquals(0, result.errors.size)
    }

    @Test
    @DisplayName("拒绝无效的租户代码 - 太短")
    fun testInvalidTenantCode_TooShort() {
        val result = validator.validateForCreate(
            TenantEntity(
                code = "ab",
                name = "Test Tenant"
            )
        )

        assertFalse(result.isValid)
        assertTrue(result.errors.any { it.code == "tenant.code.invalid_length" })
    }

    @Test
    @DisplayName("拒绝无效的租户代码 - 包含非法字符")
    fun testInvalidTenantCode_InvalidCharacters() {
        val result = validator.validateForCreate(
            TenantEntity(
                code = "invalid code!",
                name = "Test Tenant"
            )
        )

        assertFalse(result.isValid)
        assertTrue(result.errors.any { it.code == "tenant.code.invalid_format" })
    }

    @Test
    @DisplayName("拒绝空的租户名称")
    fun testEmptyTenantName() {
        val result = validator.validateForCreate(
            TenantEntity(
                code = "valid_code",
                name = ""
            )
        )

        assertFalse(result.isValid)
        assertTrue(result.errors.any { it.code == "tenant.name.required" })
    }

    @Test
    @DisplayName("拒绝过期的过期时间")
    fun testExpiredExpireTime() {
        val result = validator.validateForCreate(
            TenantEntity(
                code = "valid_code",
                name = "Test Tenant",
                expireTime = java.time.OffsetDateTime.now().minusDays(1)
            )
        )

        assertFalse(result.isValid)
        assertTrue(result.errors.any { it.code == "tenant.expireTime.invalid" })
    }

    @Test
    @DisplayName("接受有效的状态值")
    fun testValidStatus() {
        val result = validator.validateForCreate(
            TenantEntity(
                code = "valid_code",
                name = "Test Tenant",
                status = 1
            )
        )

        assertTrue(result.isValid)
    }

    @Test
    @DisplayName("拒绝无效的状态值")
    fun testInvalidStatus() {
        val result = validator.validateForCreate(
            TenantEntity(
                code = "valid_code",
                name = "Test Tenant",
                status = 2
            )
        )

        assertFalse(result.isValid)
        assertTrue(result.errors.any { it.code == "tenant.status.invalid" })
    }

    @Test
    @DisplayName("更新时允许部分字段为空")
    fun testUpdateWithPartialFields() {
        val result = validator.validateForUpdate(
            TenantEntity(
                id = 1L,
                name = "Updated Name"
                // code 和其他字段为空
            )
        )

        assertTrue(result.isValid)
    }

    @Test
    @DisplayName("更新时验证提供的字段")
    fun testUpdateValidation() {
        val result = validator.validateForUpdate(
            TenantEntity(
                id = 1L,
                name = "Updated Name",
                status = 2  // 无效状态
            )
        )

        assertFalse(result.isValid)
        assertTrue(result.errors.any { it.field == "status" })
    }
}

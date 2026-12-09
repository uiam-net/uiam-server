package net.uiam.job.support

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * CRON 归一 + 粗检单测（对齐 acme JobCronValidatorTest 语义）。
 */
class JobCronValidatorTest {

    @Test
    fun `dom 与 dow 双星时 dow 置问号`() {
        assertEquals("0 5 * * * ?", JobCronValidator.normalizeAndValidate("0 5 * * * *"))
        assertEquals("0 5 * * * ?", JobCronValidator.normalizeAndValidate("  0   5   *   *   *   *  "))
    }

    @Test
    fun `七段带年原样返回`() {
        assertEquals("0 0 2 * * ? 2027", JobCronValidator.normalizeAndValidate("0 0 2 * * ? 2027"))
    }

    @Test
    fun `dow 已是问号不重复处理`() {
        assertEquals("0 40 3 * * ?", JobCronValidator.normalizeAndValidate("0 40 3 * * ?"))
    }

    @Test
    fun `段数非法抛出带段数提示`() {
        val e = assertFailsWith<IllegalArgumentException> { JobCronValidator.normalizeAndValidate("0 5 * *") }
        assertTrue(e.message!!.contains("段数须为 6 或 7"))
    }

    @Test
    fun `空白抛出`() {
        assertFailsWith<IllegalArgumentException> { JobCronValidator.normalizeAndValidate("   ") }
    }

    @Test
    fun `英文月缩写拒绝`() {
        val e = assertFailsWith<IllegalArgumentException> { JobCronValidator.normalizeAndValidate("0 0 2 JAN * ?") }
        assertTrue(e.message!!.contains("不支持英文缩写"))
    }

    @Test
    fun `日 W 后缀走英文缩写分支`() {
        val e = assertFailsWith<IllegalArgumentException> { JobCronValidator.normalizeAndValidate("0 0 2 1W * ?") }
        assertTrue(e.message!!.contains("不支持英文缩写"), "W 是字母应走英文缩写分支，实际：${e.message}")
    }

    @Test
    fun `白名单外字符拒绝`() {
        val e = assertFailsWith<IllegalArgumentException> { JobCronValidator.normalizeAndValidate("0 0 2 1! * ?") }
        assertTrue(e.message!!.contains("不支持字符"), "非字母非法字符应走不支持字符分支，实际：${e.message}")
    }

    @Test
    fun `L 字符放行`() {
        assertEquals("0 0 2 L * ?", JobCronValidator.normalizeAndValidate("0 0 2 L * ?"))
    }
}

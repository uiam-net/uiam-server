package net.uiam.authz.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

/**
 * API 路径模板化单测（纯函数）。
 */
class ApiUsagePathNormalizerTest {

    @Test
    fun `replaces numeric and uuid segments with template token`() {
        assertEquals(
            "/admv1/users/{id}/roles",
            ApiUsagePathNormalizer.normalize("/admv1/users/12345/roles")
        )
        assertEquals(
            "/admv1/agents/{id}/tool-call-digest",
            ApiUsagePathNormalizer.normalize(
                "/admv1/agents/01923f7e-8b1c-7abc-9d2e-4f5a6b7c8d9e/tool-call-digest"
            )
        )
    }

    @Test
    fun `keeps static segments and query free uri untouched`() {
        assertEquals("/admv1/identity/nl-query", ApiUsagePathNormalizer.normalize("/admv1/identity/nl-query"))
        assertEquals("/", ApiUsagePathNormalizer.normalize("/"))
        assertEquals("", ApiUsagePathNormalizer.normalize(""))
    }

    @Test
    fun `does not rewrite non numeric long segments`() {
        // 32 位十六进制无连字符：不是 UUID 规范形，不模板化（避免误伤业务码路径段）
        assertEquals("/v1/codes/abc123def456", ApiUsagePathNormalizer.normalize("/v1/codes/abc123def456"))
    }

    @Test
    fun `truncates overlong path to column width`() {
        val longPath = ("/very/long/" + "seg/").repeat(80)

        val normalized = ApiUsagePathNormalizer.normalize(longPath)

        assertEquals(ApiUsagePathNormalizer.MAX_PATH_LENGTH, normalized.length)
    }
}

package net.uiam.core.web

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.any
import org.mockito.Mockito.eq
import org.mockito.Mockito.isNull
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.springframework.beans.factory.ObjectProvider
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.web.servlet.HandlerExceptionResolver
import org.springframework.web.servlet.ModelAndView
import tech.zhenbei.unilibs.rest.problem.ProblemException

class MvcExceptionDelegateTest {

    private val resolver = mock(HandlerExceptionResolver::class.java)

    @Suppress("UNCHECKED_CAST")
    private fun provider(available: Boolean): ObjectProvider<HandlerExceptionResolver> {
        val provider = mock(ObjectProvider::class.java) as ObjectProvider<HandlerExceptionResolver>
        `when`(provider.ifAvailable).thenReturn(if (available) resolver else null)
        return provider
    }

    private val request = MockHttpServletRequest("POST", "/v1/example")
    private val response = MockHttpServletResponse()
    private val problem = ProblemException("validation_error", "示例业务失败")

    @Test
    fun `解析器接管时返回 true 并把原异常原样交出去`() {
        `when`(resolver.resolveException(any(), any(), isNull(), any())).thenReturn(ModelAndView())

        assertTrue(MvcExceptionDelegate.resolve(provider(available = true), request, response, problem))

        val captured = org.mockito.ArgumentCaptor.forClass(Exception::class.java)
        verify(resolver).resolveException(eq(request), eq(response), isNull(), captured.capture())
        assertSame(problem, captured.value)
    }

    @Test
    fun `解析器缺席时返回 false 且不触碰任何东西`() {
        val absent = mock(HandlerExceptionResolver::class.java)

        assertFalse(MvcExceptionDelegate.resolve(provider(available = false), request, response, problem))

        verifyNoInteractions(absent)
    }

    @Test
    fun `解析器未接管时返回 false`() {
        `when`(resolver.resolveException(any(), any(), isNull(), any())).thenReturn(null)

        assertFalse(MvcExceptionDelegate.resolve(provider(available = true), request, response, problem))
    }

    @Test
    fun `解析器自身出错时吞掉次生异常并返回 false`() {
        `when`(resolver.resolveException(any(), any(), isNull(), any()))
            .thenThrow(IllegalStateException("advice exploded"))

        assertFalse(MvcExceptionDelegate.resolve(provider(available = true), request, response, problem))
    }
}

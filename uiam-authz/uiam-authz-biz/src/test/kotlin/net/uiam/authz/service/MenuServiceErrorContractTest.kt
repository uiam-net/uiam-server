package net.uiam.authz.service

import org.jooq.impl.DSL
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import net.uiam.authz.domain.entity.MenuEntity
import net.uiam.authz.domain.req.MenuSaveReq
import net.uiam.authz.repository.MenuRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * R18 错误契约：MenuService 调用方可触发的业务失败（菜单不存在 / 存在子菜单）
 * 必须走 throwError(ErrorCodeEnum, …) 的 problem+json 契约，不再落 500。
 */
class MenuServiceErrorContractTest {

    private val menuRepository = mock(MenuRepository::class.java)

    private val service = MenuService(menuRepository)

    @Test
    fun `update with unknown identifier maps to resource_not_found`() {
        val missing = "missing-menu-xyz"

        val ex = assertThrows(ProblemException::class.java) {
            service.update(missing, MenuSaveReq(label = "新名称"))
        }

        assertEquals("resource_not_found", ex.code)
        assertTrue(ex.message!!.contains(missing), "detail 应保留调用方传入的标识: ${ex.message}")
    }

    @Test
    fun `delete with unknown identifier maps to resource_not_found`() {
        val missing = "missing-menu-xyz"

        val ex = assertThrows(ProblemException::class.java) {
            service.delete(missing)
        }

        assertEquals("resource_not_found", ex.code)
        assertTrue(ex.message!!.contains(missing), "detail 应保留调用方传入的标识: ${ex.message}")
    }

    @Test
    fun `create with unknown parent identifier maps to resource_not_found`() {
        val missingParent = "missing-parent-xyz"

        val ex = assertThrows(ProblemException::class.java) {
            service.create(MenuSaveReq(code = "new-menu", label = "新菜单", parentId = missingParent))
        }

        assertEquals("resource_not_found", ex.code)
        assertTrue(ex.message!!.contains(missingParent), "detail 应保留调用方传入的标识: ${ex.message}")
    }

    @Test
    fun `delete menu with children maps to operation_not_allowed`() {
        // 仓储方法形参为 Kotlin 非空类型：全部用具体实参 stub，不用 any()（会传 null 触发 NPE）
        val cond = DSL.trueCondition()
        val menu = MenuEntity(id = 101L, uuid = null, code = "menu-a", label = "菜单A")
        `when`(menuRepository.activeCondition()).thenReturn(cond)
        `when`(menuRepository.getByInternalId(999901L)).thenReturn(menu)
        `when`(menuRepository.countChildren(101L, cond)).thenReturn(2)

        val ex = assertThrows(ProblemException::class.java) {
            service.delete("999901")
        }

        assertEquals("operation_not_allowed", ex.code)
    }
}

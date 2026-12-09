package net.uiam.authz.engine

import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.model.AuthorizationModel
import net.uiam.authz.engine.abac.AbacAuthorizationModel
import net.uiam.authz.engine.abac.AbacConditionEvaluator
import net.uiam.authz.engine.acl.AclAuthorizationModel
import net.uiam.authz.engine.rbac.RbacAuthorizationModel
import net.uiam.authz.engine.rebac.RebacAuthorizationModel
import net.uiam.authz.repository.AbacPolicyRepository
import net.uiam.authz.repository.AclEntryRepository
import net.uiam.authz.service.PermissionCheckService

/**
 * 多实现注册模式守卫（多模型权限系统）。
 *
 * 路由机制是 `List<AuthorizationModel>` → `associateBy { type() }`：
 * - **完备性**：`AuthzModelTypeEnum` 每个值都必须有实现 bean——否则新枚举值
 *   只有运行时 fail-closed deny，本守卫让它在构建期变红（新模型 = 枚举 + 实现
 *   成对提交，防止单边漂移）；
 * - **唯一性**：两个实现声明同一 `type()` 时 `associateBy` 静默取后者，
 *   这里显式断言无遮蔽（PDP 构造器另有启动期 check 双保险）。
 *
 * 新增模型（如 ReBAC）时：在本测试的 [allModels] 登记新实现——忘记登记即红。
 */
class AuthorizationModelRegistryTest {

    /** 与 Spring 容器等价的实现全集（真实实现类 + mock 依赖，不启容器） */
    private fun allModels(): List<AuthorizationModel> = listOf(
        RbacAuthorizationModel(Mockito.mock(PermissionCheckService::class.java)),
        AbacAuthorizationModel(
            Mockito.mock(AbacPolicyRepository::class.java),
            AbacConditionEvaluator(),
        ),
        AclAuthorizationModel(Mockito.mock(AclEntryRepository::class.java)),
        RebacAuthorizationModel(null),
    )

    @Test
    fun `every authz model enum value has a registered implementation`() {
        val registered = allModels().associateBy { it.type() }.keys
        val missing = AuthzModelTypeEnum.entries - registered

        assertTrue(
            missing.isEmpty(),
            "AuthzModelTypeEnum 有值无实现: $missing —— 新模型必须枚举与实现成对提交，" +
                "并在 allModels() 登记",
        )
    }

    @Test
    fun `model types are unique so associateBy never silently shadows`() {
        val types = allModels().map { it.type() }

        assertEquals(
            types.size,
            types.toSet().size,
            "多个 AuthorizationModel 声明了同一 type()，associateBy 会静默遮蔽只剩一个",
        )
    }

    @Test
    fun `pdp constructor fails loud on duplicate types`() {
        val rbac = RbacAuthorizationModel(Mockito.mock(PermissionCheckService::class.java))
        val imposter = object : AuthorizationModel {
            override fun type() = AuthzModelTypeEnum.RBAC
            override fun evaluate(request: net.uiam.authz.domain.model.AuthorizationRequest) =
                net.uiam.authz.domain.model.AuthorizationDecision.permit(type(), "imposter")
        }

        val ex = runCatching {
            PolicyDecisionServiceImpl(
                models = listOf(rbac, imposter),
                spaceModelResolver = Mockito.mock(SpaceModelResolver::class.java),
            )
        }.exceptionOrNull()

        assertTrue(ex is IllegalStateException, "重复 type() 应启动期 fail-loud，实际: $ex")
        assertTrue(ex.message.orEmpty().contains("RBAC"))
    }
}

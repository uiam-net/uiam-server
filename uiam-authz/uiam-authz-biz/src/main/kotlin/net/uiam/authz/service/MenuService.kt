package net.uiam.authz.service

import net.uiam.authz.domain.entity.MenuEntity
import net.uiam.authz.domain.req.MenuSaveReq
import net.uiam.authz.domain.resp.MenuResp
import net.uiam.authz.domain.resp.UserResourcesResp
import net.uiam.authz.repository.MenuRepository
import net.uiam.authz.search.MenuRsqlFilterAdapter
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.OffsetDateTime

/**
 * 菜单服务
 *
 * 业务逻辑层，委托数据访问给 MenuRepository。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Service
open class MenuService(
    private val menuRepository: MenuRepository
) {

    private val logger = LoggerFactory.getLogger(MenuService::class.java)

    /**
     * 获取菜单树
     *
     * @return 菜单树形结构
     */
    open fun getMenuTree(): List<MenuEntity> {
        val allMenus = menuRepository.selectByCondition(menuRepository.activeCondition())
        return buildTree(allMenus)
    }

    /**
     * 获取菜单树（管理面 Resp 契约；uuid 出网，实体不出契约）
     */
    open fun getMenuTreeResps(): List<MenuResp> {
        val allMenus = menuRepository.selectByCondition(menuRepository.activeCondition())
        val uuidById = uuidMapOf(allMenus)
        return buildTree(allMenus).map { it.toManageResp(uuidById) }
    }

    /**
     * 获取菜单分页列表（统一查询标准入口）
     *
     * filter 为 AND-only RSQL（MenuRsqlFilterAdapter 白名单编译），q 为关键词
     * contains，sort 为 `a,-b` 白名单排序；软删基线在仓储层强制追加。
     *
     * @param filter RSQL filter（已由 controller 完成 legacy 参数合并）
     * @param q 关键词
     * @param sort 排序
     * @param pageNum 页码（1-based，已 clamp）
     * @param pageSize 每页大小（已 clamp）
     * @return 分页结果
     */
    open fun getMenuPageByFilter(
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<MenuEntity> {
        val extra = listOfNotNull(
            MenuRsqlFilterAdapter.parse(filter),
            MenuRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }

        return menuRepository.pageMenusByFilter(
            extraCondition = extra,
            orderBy = MenuRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize
        )
    }

    /**
     * 分页查询菜单（管理面 Resp 契约）
     */
    open fun getMenuRespPageByFilter(
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<MenuResp> {
        val page = getMenuPageByFilter(filter, q, sort, pageNum, pageSize)
        val uuidById = uuidMapOf(menuRepository.selectByCondition(menuRepository.activeCondition()))
        return PageResult.of(
            page.data.map { it.toManageResp(uuidById) },
            page.pagination.total,
            page.pagination.page,
            page.pagination.size
        )
    }

    /**
     * 获取菜单详情（管理面 Resp 契约）
     */
    open fun getRespByIdentifier(identifier: String): MenuResp? {
        val menu = getByIdentifier(identifier) ?: return null
        val uuidById = uuidMapOf(menuRepository.selectByCondition(menuRepository.activeCondition()))
        return menu.toManageResp(uuidById)
    }

    /**
     * 根据标识获取菜单
     *
     * @param identifier 菜单UUID或内部ID
     * @return 菜单实体
     */
    open fun getByIdentifier(identifier: String): MenuEntity? {
        if (identifier.isBlank()) {
            return null
        }

        val byUuid = menuRepository.getByUuid(identifier, menuRepository.activeCondition())
        if (byUuid != null) {
            return byUuid
        }

        val internalId = identifier.toLongOrNull() ?: return null
        return menuRepository.getByInternalId(internalId)
            ?.takeIf { it.deletedAt == null }
    }

    /**
     * 创建菜单
     *
     * @param menu 菜单实体
     * @return 创建的菜单
     */
    @Transactional
    open fun create(menu: MenuEntity): MenuEntity {
        menuRepository.insert(menu)
        return menu
    }

    /**
     * 创建菜单（管理面 Req/Resp 契约）
     */
    @Transactional
    open fun create(req: MenuSaveReq): MenuResp {
        val menu = MenuEntity(
            code = req.code,
            type = req.type ?: 2,
            label = req.label,
            labelEn = req.labelEn,
            icon = req.icon,
            router = req.router,
            state = req.state ?: 1,
            sortOrder = req.sortOrder ?: 0,
            parentId = req.parentId?.let { requireMenuInternalId(it) },
            rule = req.rule,
            isVisible = req.isVisible ?: true
        )
        menuRepository.insert(menu)
        val uuidById = uuidMapOf(menuRepository.selectByCondition(menuRepository.activeCondition()))
        return menu.toManageResp(uuidById)
    }

    /**
     * 更新菜单（管理面 Req/Resp 契约；字段三态：缺省 null=不变，parentId 空串=解绑为根菜单）
     *
     * @param identifier 菜单UUID或内部ID
     * @param req 更新请求
     * @return 更新后的菜单
     */
    @Transactional
    open fun update(identifier: String, req: MenuSaveReq): MenuResp {
        val menu = getByIdentifier(identifier)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "菜单不存在: $identifier")
        val internalId = menu.id ?: throw IllegalStateException("菜单内部ID缺失: $identifier")

        req.label?.let { menu.label = it }
        req.labelEn?.let { menu.labelEn = it }
        req.code?.let { menu.code = it }
        req.type?.let { menu.type = it }
        req.icon?.let { menu.icon = it }
        req.router?.let { menu.router = it }
        req.state?.let { menu.state = it }
        req.sortOrder?.let { menu.sortOrder = it }
        if (req.parentId != null) {
            menu.parentId = req.parentId!!.takeIf { it.isNotBlank() }?.let { requireMenuInternalId(it) }
        }
        req.rule?.let { menu.rule = it }
        req.isVisible?.let { menu.isVisible = it }
        menu.updatedAt = OffsetDateTime.now()

        menuRepository.updateById(internalId, menu)
        val uuidById = uuidMapOf(menuRepository.selectByCondition(menuRepository.activeCondition()))
        return menu.toManageResp(uuidById)
    }

    /**
     * 删除菜单
     *
     * @param identifier 菜单UUID或内部ID
     * @return 删除的菜单数量
     */
    @Transactional
    open fun delete(identifier: String): Int {
        val menu = getByIdentifier(identifier)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "菜单不存在: $identifier")
        val internalId = menu.id ?: throw IllegalStateException("菜单内部ID缺失: $identifier")

        val childCount = menuRepository.countChildren(internalId, menuRepository.activeCondition())
        if (childCount > 0) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "存在子菜单，无法删除")
        }

        return menuRepository.deleteById(internalId)
    }

    /**
     * 批量更改菜单状态
     *
     * @param ids 菜单ID列表
     * @param state 新状态
     * @return 更新的数量
     */
    @Transactional
    open fun changeState(ids: List<String>, state: Int): Int {
        val internalIds = ids.mapNotNull { resolveMenuInternalId(it) }.distinct()
        if (internalIds.isEmpty()) {
            return 0
        }

        return menuRepository.updateState(internalIds, state)
    }

    /**
     * 获取所有权限标识列表
     *
     * @return 权限标识列表
     */
    open fun getPermissionList(): List<String> {
        return menuRepository.selectDistinctRules(menuRepository.activeCondition())
    }

    /**
     * 根据权限代码获取用户可见的菜单列表
     *
     * @param permissionCodes 用户权限代码集合
     * @return 菜单列表
     */
    open fun getMenusByPermissions(permissionCodes: Set<String?>): List<UserResourcesResp.MenuResp> {
        logger.debug("按权限加载菜单: permissionCount={}", permissionCodes.size)

        val allMenus = menuRepository.selectByCondition(menuRepository.activeCondition())
        val uuidById = allMenus.mapNotNull { menu ->
            val internalId = menu.id ?: return@mapNotNull null
            val uuid = menu.uuid ?: return@mapNotNull null
            internalId to uuid
        }.toMap()

        return allMenus.map { it.toResp(uuidById) }
            .filter { menu -> menu.rule == null || permissionCodes.contains(menu.rule) }
    }

    /**
     * 构建菜单树
     *
     * @param menus 所有菜单列表
     * @return 树形结构
     */
    private fun buildTree(menus: List<MenuEntity>): List<MenuEntity> {
        val idMap = menus.associateBy { it.id }
        val rootMenus = mutableListOf<MenuEntity>()

        menus.forEach { menu ->
            if (menu.parentId == null) {
                rootMenus.add(menu)
            } else {
                val parent = idMap[menu.parentId]
                if (parent != null) {
                    if (parent.children == null) {
                        parent.children = mutableListOf()
                    }
                    (parent.children as MutableList).add(menu)
                }
            }
        }

        return rootMenus
    }

    /**
     * MenuEntity 转换为 MenuResp
     */
    private fun MenuEntity.toResp(uuidById: Map<Long, String>): UserResourcesResp.MenuResp {
        return UserResourcesResp.MenuResp(
            id = this.uuid ?: throw IllegalStateException("菜单UUID为空: ${this.id ?: "unknown"}"),
            type = this.type ?: 2,
            label = this.label ?: "",
            labelEn = this.labelEn,
            icon = this.icon,
            router = this.router,
            state = this.state ?: 1,
            order = this.sortOrder ?: 0,
            parentId = this.parentId?.let { parentId ->
                uuidById[parentId] ?: menuRepository.getByInternalId(parentId)?.uuid
                ?: throw IllegalStateException("父菜单UUID为空: $parentId")
            },
            rule = this.rule,
            createdAt = this.createdAt,
            updatedAt = this.updatedAt
        )
    }

    private fun resolveMenuInternalId(identifier: String): Long? {
        return getByIdentifier(identifier)?.id ?: identifier.toLongOrNull()
    }

    private fun requireMenuInternalId(identifier: String): Long {
        return resolveMenuInternalId(identifier)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "菜单不存在: $identifier")
    }

    private fun uuidMapOf(menus: List<MenuEntity>): Map<Long, String> =
        menus.mapNotNull { m ->
            val internalId = m.id ?: return@mapNotNull null
            val uuid = m.uuid ?: return@mapNotNull null
            internalId to uuid
        }.toMap()

    /**
     * MenuEntity 转换为管理面 [MenuResp]（树形 children 同步转换）
     */
    private fun MenuEntity.toManageResp(uuidById: Map<Long, String>): MenuResp {
        return MenuResp(
            id = this.uuid ?: throw IllegalStateException("菜单UUID为空: ${this.id ?: "unknown"}"),
            internalId = this.id,
            code = this.code,
            type = this.type,
            label = this.label,
            labelEn = this.labelEn,
            icon = this.icon,
            router = this.router,
            state = this.state,
            sortOrder = this.sortOrder,
            parentId = this.parentId?.let { parentId ->
                uuidById[parentId] ?: menuRepository.getByInternalId(parentId)?.uuid
                ?: throw IllegalStateException("父菜单UUID为空: $parentId")
            },
            rule = this.rule,
            isVisible = this.isVisible,
            children = this.children?.map { it.toManageResp(uuidById) },
            createdAt = this.createdAt,
            updatedAt = this.updatedAt
        )
    }
}

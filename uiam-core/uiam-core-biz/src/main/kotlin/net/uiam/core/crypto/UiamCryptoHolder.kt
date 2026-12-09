package net.uiam.core.crypto

/**
 * UIAM 加密层静态中转（静态持有中转模式）。
 *
 * 存在动机：[net.uiam.search.MembershipRsqlFilterAdapter] 是 Kotlin object（静态面），
 * 拿不到 Spring bean——RSQL email/phone selector 的盲索引编译经 [require] 取装配好的实现。
 *
 * 宿主装配（[UiamCryptoConfiguration]）启动时统一 [set]；装配守卫在 bean 创建处
 * fail-fast（密钥缺失/非法/同值拒绝启动），故业务面上 require() 不为空——null 分支只剩
 * 「宿主装配缺失」一种理论情形。
 */
object UiamCryptoHolder {

    @Volatile
    private var instance: UiamCryptoService? = null

    @JvmStatic
    fun set(service: UiamCryptoService) {
        instance = service
    }

    @JvmStatic
    fun require(): UiamCryptoService {
        return instance ?: throw IllegalStateException("UIAM 加密层未装配")
    }

    /** 测试隔离用：还原「未装配」状态（internal，公共面不暴露）。 */
    internal fun clear() {
        instance = null
    }
}

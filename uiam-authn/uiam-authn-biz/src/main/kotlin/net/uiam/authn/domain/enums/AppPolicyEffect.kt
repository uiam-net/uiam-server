package net.uiam.authn.domain.enums

enum class AppPolicyEffect {
    ALLOW, DENY;
    companion object {
        fun of(name: String): AppPolicyEffect = valueOf(name.uppercase())
    }
}

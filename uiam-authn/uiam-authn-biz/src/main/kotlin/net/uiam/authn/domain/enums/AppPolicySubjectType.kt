package net.uiam.authn.domain.enums

enum class AppPolicySubjectType {
    IDENTITY, MEMBERSHIP, GROUP, ORG, ROLE;
    companion object {
        fun of(name: String): AppPolicySubjectType = valueOf(name.uppercase())
    }
}

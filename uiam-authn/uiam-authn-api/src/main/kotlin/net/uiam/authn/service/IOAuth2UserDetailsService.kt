package net.uiam.authn.service

import org.springframework.security.core.userdetails.UserDetails
import org.springframework.security.core.userdetails.UserDetailsService

/**
 * OAuth2 用户详情服务接口
 * 
 * 统一使用 UIAM 用户体系，从 users 表加载用户信息
 * 
 * @author UIAM Team
 */
interface IOAuth2UserDetailsService : UserDetailsService {

    /**
     * 根据用户名加载用户详情
     * 
     * @param username 用户名
     * @return UserDetails
     */
    override fun loadUserByUsername(username: String): UserDetails
}

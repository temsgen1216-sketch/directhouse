package com.directhouse.config;

import com.directhouse.security.JwtAuthenticationFilter;
import com.directhouse.security.JwtAuthenticationEntryPoint;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * Security Configuration for Direct House Application.
 *
 * This class configures Spring Security for a stateless REST API using JWT authentication.
 * It defines which endpoints are public and which require authentication.
 *
 * Key Concepts:
 * - Stateless: No sessions, all authentication via JWT tokens
 * - CSRF disabled: Not needed for stateless REST APIs
 * - JwtAuthenticationFilter: Validates JWT tokens on each request
 * - JwtAuthenticationEntryPoint: Returns 401 for unauthenticated requests
 * - SecurityContextHolder: Stores authentication info for current request
 */
@Configuration
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;
    private final JwtAuthenticationEntryPoint jwtAuthenticationEntryPoint;

    /**
     * Constructor injection for JwtAuthenticationFilter and JwtAuthenticationEntryPoint.
     *
     * @param jwtAuthenticationFilter the JWT filter to validate tokens
     * @param jwtAuthenticationEntryPoint the entry point for unauthenticated requests
     */
    @Autowired
    public SecurityConfig(JwtAuthenticationFilter jwtAuthenticationFilter,
                         JwtAuthenticationEntryPoint jwtAuthenticationEntryPoint) {
        this.jwtAuthenticationFilter = jwtAuthenticationFilter;
        this.jwtAuthenticationEntryPoint = jwtAuthenticationEntryPoint;
    }

    /**
     * Configure the HTTP security for the application.
     *
     * Flow:
     * 1. Set AuthenticationEntryPoint to return 401 for unauthenticated access
     * 2. Disable CSRF protection (not needed for stateless REST APIs)
     * 3. Set session creation policy to STATELESS (no server-side sessions)
     * 4. Define which endpoints are public (don't require authentication)
     * 5. Require authentication for all other endpoints
     * 6. Add JWT filter before UsernamePasswordAuthenticationFilter
     *
     * @param http the HttpSecurity object to configure
     * @return the configured SecurityFilterChain
     * @throws Exception if configuration fails
     */
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                // Set custom entry point for unauthenticated requests
                // Returns 401 Unauthorized instead of default 403 Forbidden
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(jwtAuthenticationEntryPoint)
                )

                // Disable CSRF protection
                // Explanation: CSRF tokens are only needed for stateful apps with sessions.
                // Our REST API is stateless and uses tokens for authentication, not cookies.
                .csrf(csrf -> csrf.disable())

                // Set session creation policy to STATELESS
                // Explanation: We don't want Spring Security to create sessions.
                // Each request is self-contained with JWT token.
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

                // Configure endpoint authorization
                .authorizeHttpRequests(authz -> authz
                        // Public endpoints - no authentication required
                        .requestMatchers(HttpMethod.POST, "/api/users/register").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/users/login").permitAll()

                        // Swagger and OpenAPI endpoints - public for API documentation
                        .requestMatchers(
                                "/swagger-ui.html",
                                "/swagger-ui/**",
                                "/v3/api-docs/**",
                                "/v3/api-docs",
                                "/swagger-resources",
                                "/swagger-resources/**"
                        ).permitAll()

                        // Role-based endpoint protection
                        // Only users with ADMIN role can access admin endpoints
                        .requestMatchers(HttpMethod.GET, "/api/admin/**").hasRole("ADMIN")
                        .requestMatchers(HttpMethod.POST, "/api/admin/**").hasRole("ADMIN")
                        .requestMatchers(HttpMethod.PUT, "/api/admin/**").hasRole("ADMIN")
                        .requestMatchers(HttpMethod.DELETE, "/api/admin/**").hasRole("ADMIN")

                        // Only users with OWNER role can access owner endpoints
                        .requestMatchers(HttpMethod.GET, "/api/owner/**").hasRole("OWNER")
                        .requestMatchers(HttpMethod.POST, "/api/owner/**").hasRole("OWNER")
                        .requestMatchers(HttpMethod.PUT, "/api/owner/**").hasRole("OWNER")
                        .requestMatchers(HttpMethod.DELETE, "/api/owner/**").hasRole("OWNER")

                        // All other endpoints require authentication
                        .anyRequest().authenticated()
                )

                // Add JWT filter before UsernamePasswordAuthenticationFilter
                // Explanation: Our filter runs before the default form login filter.
                // This ensures JWT tokens are validated before other authentication mechanisms.
                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }
}

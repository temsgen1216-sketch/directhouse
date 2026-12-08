package com.directhouse.security;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;

import java.io.IOException;

/**
 * JWT Authentication Entry Point.
 *
 * Purpose:
 * This component handles unauthenticated access attempts to protected endpoints.
 * It returns HTTP 401 Unauthorized instead of Spring's default HTTP 403 Forbidden.
 *
 * When called:
 * - A request reaches a protected endpoint (requires authentication)
 * - No valid JWT token is present (or token is missing)
 * - Spring Security calls this entry point
 * - We return 401 Unauthorized with a JSON error message
 *
 * Difference between 401 and 403:
 * - 401 Unauthorized: No authentication credentials provided
 * - 403 Forbidden: Authenticated but lacks permission (e.g., wrong role)
 *
 * Example scenarios:
 * 1. GET /api/users/1 without token → 401 Unauthorized (no auth)
 * 2. GET /api/admin/users with CUSTOMER token → 403 Forbidden (insufficient permission)
 * 3. POST /api/users/login → 200 OK (public endpoint, no auth needed)
 */
@Component
public class JwtAuthenticationEntryPoint implements AuthenticationEntryPoint {

    /**
     * Handle authentication exceptions and return 401 Unauthorized.
     *
     * Flow:
     * 1. Set HTTP status to 401 Unauthorized
     * 2. Set response content type to JSON
     * 3. Write JSON error message to response
     *
     * @param request the HTTP request
     * @param response the HTTP response
     * @param authException the authentication exception
     * @throws IOException if an IO error occurs
     * @throws ServletException if a servlet error occurs
     */
    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                        AuthenticationException authException) throws IOException, ServletException {

        // Set HTTP status to 401 Unauthorized
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);

        // Set response content type to JSON
        response.setContentType("application/json");

        // Write JSON error response
        response.getWriter().write("{\"error\": \"Unauthorized: Authentication token is missing or invalid\"}");
    }
}

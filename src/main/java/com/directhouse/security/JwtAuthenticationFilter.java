package com.directhouse.security;

import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * JWT Authentication Filter.
 *
 * Purpose:
 * This filter intercepts every HTTP request and validates the JWT token if present.
 * It integrates with Spring Security's SecurityContextHolder to establish authentication.
 */
@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final Logger logger = LoggerFactory.getLogger(JwtAuthenticationFilter.class);

    private final JwtService jwtService;

    /**
     * Constructor injection for JwtService.
     *
     * @param jwtService the service for JWT token validation
     */
    @Autowired
    public JwtAuthenticationFilter(JwtService jwtService) {
        this.jwtService = jwtService;
    }

    /**
     * Filter method that runs for each HTTP request.
     */
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        try {
            // Extract the Authorization header
            String authorizationHeader = request.getHeader("Authorization");
            logger.debug("Processing request to: {} - Authorization header present: {}", request.getRequestURI(), authorizationHeader != null);

            // Check if header exists and has the correct format
            if (authorizationHeader != null && authorizationHeader.startsWith("Bearer ")) {
                // Extract the token (remove "Bearer " prefix)
                String token = authorizationHeader.substring(7); // 7 = "Bearer ".length()
                logger.debug("Extracted JWT token from Authorization header");

                // Validate the token
                if (jwtService.validateToken(token)) {
                    logger.debug("JWT token validation succeeded");
                    
                    // Extract the email from the valid token
                    String email = jwtService.extractEmail(token);
                    logger.info("JWT authentication successful for email: {}", email);

                    // Extract the role from the valid token
                    String role = jwtService.extractRole(token);
                    logger.info("User role extracted from token: {}", role);

                    // Create a Spring Security authority from the role
                    // The authority name must be prefixed with "ROLE_" for Spring Security conventions
                    GrantedAuthority authority = new SimpleGrantedAuthority("ROLE_" + role);
                    List<GrantedAuthority> authorities = new ArrayList<>();
                    authorities.add(authority);

                    // Create a Spring Security Authentication object with email as principal and role as authority
                    UsernamePasswordAuthenticationToken authentication = 
                        new UsernamePasswordAuthenticationToken(
                            email,                    // principal: who is the user
                            token,                    // credentials: the JWT token
                            authorities               // authorities: user's roles
                        );

                    // Store the authentication in SecurityContextHolder
                    SecurityContextHolder.getContext().setAuthentication(authentication);
                    logger.debug("SecurityContextHolder authentication set for email: {} with role: {}", email, role);

                    // Continue to the next filter/endpoint with authentication set
                    filterChain.doFilter(request, response);
                } else {
                    logger.warn("JWT token validation failed for request to: {}", request.getRequestURI());
                    // Token is invalid or expired
                    sendUnauthorizedError(response, "Invalid or expired token");
                }
            } else {
                // No Authorization header or invalid format
                logger.debug("No valid Authorization header found, continuing without authentication");
                // Continue anyway; SecurityConfig will decide if auth is required
                filterChain.doFilter(request, response);
            }
        } catch (JwtException | IllegalArgumentException e) {
            // Token parsing error
            logger.error("JWT exception during filter processing: {} - {}", e.getClass().getSimpleName(), e.getMessage());
            sendUnauthorizedError(response, "Token validation failed: " + e.getMessage());
        } catch (Exception e) {
            logger.error("Unexpected exception in JWT filter: {} - {}", e.getClass().getSimpleName(), e.getMessage());
            sendUnauthorizedError(response, "Authentication error: " + e.getMessage());
        }
    }

    /**
     * Send a 401 Unauthorized error response.
     *
     * @param response the HTTP response
     * @param message the error message
     * @throws IOException if an IO error occurs
     */
    private void sendUnauthorizedError(HttpServletResponse response, String message) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\": \"" + message + "\"}");
    }
}

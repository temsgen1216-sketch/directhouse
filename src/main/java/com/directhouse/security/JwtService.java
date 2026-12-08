package com.directhouse.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;

/**
 * Service for JWT token operations.
 * Handles token generation, validation, and claim extraction.
 *
 * The JWT_SECRET environment variable must be set before running the application.
 * It should be at least 32 characters long for HS256 security.
 */
@Service
public class JwtService {

    private static final Logger logger = LoggerFactory.getLogger(JwtService.class);

    /**
     * JWT signing secret read from environment variable.
     * Must be at least 32 characters for HS256 algorithm.
     */
    @Value("${JWT_SECRET:}")
    private String jwtSecret;

    /**
     * Token expiration time in milliseconds (24 hours).
     */
    private static final long TOKEN_EXPIRATION_TIME = 24 * 60 * 60 * 1000; // 24 hours

    /**
     * Generate a JWT token for a user.
     *
     * Flow:
     * 1. Create a signing key from the JWT_SECRET
     * 2. Build a JWT token with the email as the subject
     * 3. Add the user's role as a custom claim
     * 4. Set the token to expire in 24 hours
     * 5. Sign the token with HS256 algorithm
     * 6. Serialize and return the token as a string
     *
     * @param email the user's email (becomes the subject of the token)
     * @param role the user's role (stored as custom claim "role")
     * @return the signed JWT token as a String
     * @throws IllegalArgumentException if JWT_SECRET is not set or too short
     */
    public String generateToken(String email, String role) {
        if (jwtSecret == null || jwtSecret.isBlank()) {
            logger.error("JWT_SECRET is not set or is blank. Token generation will fail.");
            throw new IllegalArgumentException("JWT_SECRET environment variable is not set");
        }

        if (jwtSecret.length() < 32) {
            logger.error("JWT_SECRET length is {} characters, but minimum 32 required for HS256", jwtSecret.length());
            throw new IllegalArgumentException("JWT_SECRET must be at least 32 characters long for HS256");
        }

        logger.info("Generating JWT token for email: {} with role: {} and JWT_SECRET length: {}", email, role, jwtSecret.length());

        // Convert secret to bytes and create a signing key
        SecretKey signingKey = Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8));

        // Calculate expiration time (current time + 24 hours)
        Date now = new Date();
        Date expirationTime = new Date(now.getTime() + TOKEN_EXPIRATION_TIME);

        // Build and sign the token
        String token = Jwts.builder()
                .subject(email)                              // Email as subject
                .claim("role", role)                         // User's role as custom claim
                .issuedAt(now)                               // Current timestamp
                .expiration(expirationTime)                  // Expiration time
                .signWith(signingKey)                        // Sign with HS256
                .compact();                                  // Serialize to string

        logger.info("Token generated successfully for email: {} with role: {} and expiration: {}", email, role, expirationTime);
        return token;
    }

    /**
     * Generate a JWT token for a user (backward compatible, without role).
     * 
     * DEPRECATED: Use generateToken(String email, String role) instead.
     * This method exists for backward compatibility during the RBAC migration.
     * It will be removed after all callers are updated to use the new method.
     *
     * @param email the user's email (becomes the subject of the token)
     * @return the signed JWT token as a String
     * @throws IllegalArgumentException if JWT_SECRET is not set or too short
     * @deprecated Use generateToken(String email, String role) with the user's role instead
     */
    @Deprecated(since = "1.1.0", forRemoval = true)
    public String generateToken(String email) {
        logger.warn("Deprecated: generateToken(email) called without role. Use generateToken(email, role) instead.");
        return generateToken(email, "CUSTOMER");  // Default to CUSTOMER role for backward compatibility
    }

    /**
     * Extract the email from a JWT token.
     *
     * Flow:
     * 1. Create a signing key from the JWT_SECRET
     * 2. Parse the token and verify its signature
     * 3. Extract the claims (token payload) from the Jws object
     * 4. Get the subject (email) from claims
     * 5. Return the email
     *
     * @param token the JWT token string
     * @return the email (subject) from the token
     * @throws JwtException if the token is invalid or signature verification fails
     */
    public String extractEmail(String token) {
        logger.debug("Extracting email from JWT token with JWT_SECRET length: {}", jwtSecret.length());

        try {
            SecretKey signingKey = Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8));

            // Parse the JWT and verify signature using JJWT 0.12.3 API
            Claims claims = Jwts.parser()
                    .setSigningKey(signingKey)              // Set the key to verify signature
                    .build()
                    .parseSignedClaims(token)               // Parse and verify the token
                    .getPayload();                          // Extract claims payload

            String email = claims.getSubject();              // Subject is the email
            logger.info("Successfully extracted email: {} from JWT token", email);
            return email;
        } catch (JwtException e) {
            logger.error("Failed to extract email from token: {} - {}", e.getClass().getSimpleName(), e.getMessage());
            throw e;
        }
    }

    /**
     * Extract the role from a JWT token.
     *
     * Flow:
     * 1. Create a signing key from the JWT_SECRET
     * 2. Parse the token and verify its signature
     * 3. Extract the claims (token payload) from the Jws object
     * 4. Get the custom "role" claim from claims
     * 5. Return the role
     *
     * @param token the JWT token string
     * @return the role from the token's custom "role" claim
     * @throws JwtException if the token is invalid or signature verification fails
     */
    public String extractRole(String token) {
        logger.debug("Extracting role from JWT token with JWT_SECRET length: {}", jwtSecret.length());

        try {
            SecretKey signingKey = Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8));

            // Parse the JWT and verify signature using JJWT 0.12.3 API
            Claims claims = Jwts.parser()
                    .setSigningKey(signingKey)              // Set the key to verify signature
                    .build()
                    .parseSignedClaims(token)               // Parse and verify the token
                    .getPayload();                          // Extract claims payload

            String role = claims.get("role", String.class); // Get the "role" claim
            logger.info("Successfully extracted role: {} from JWT token", role);
            return role;
        } catch (JwtException e) {
            logger.error("Failed to extract role from token: {} - {}", e.getClass().getSimpleName(), e.getMessage());
            throw e;
        }
    }

    /**
     * Validate a JWT token.
     *
     * Flow:
     * 1. Create a signing key from the JWT_SECRET
     * 2. Parse the token and verify its signature
     * 3. If parsing succeeds, the token is valid (signature checked, expiration checked)
     * 4. If parsing fails, the token is invalid
     * 5. Return true if valid, false if invalid
     *
     * During parsing, JJWT automatically checks:
     * - Token signature is correct
     * - Token has not expired
     * - Token format is correct (three Base64 parts separated by dots)
     *
     * @param token the JWT token string
     * @return true if the token is valid and not expired, false otherwise
     */
    public boolean validateToken(String token) {
        logger.debug("Validating JWT token with JWT_SECRET length: {}", jwtSecret.length());

        try {
            if (jwtSecret == null || jwtSecret.isBlank()) {
                logger.error("JWT_SECRET is not set or is blank during token validation");
                return false;
            }

            SecretKey signingKey = Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8));

            // Parse the JWT and verify signature using JJWT 0.12.3 API
            Jwts.parser()
                    .setSigningKey(signingKey)              // Set the key to verify signature
                    .build()
                    .parseSignedClaims(token);              // Parse and verify the token
                                                            // If this succeeds, token is valid

            logger.info("Token validation succeeded");
            return true;
        } catch (JwtException e) {
            logger.error("Token validation failed - JwtException: {} - Type: {}", e.getMessage(), e.getClass().getSimpleName());
            return false;
        } catch (IllegalArgumentException e) {
            logger.error("Token validation failed - IllegalArgumentException: {}", e.getMessage());
            return false;
        } catch (Exception e) {
            logger.error("Token validation failed - Unexpected exception: {} - Type: {}", e.getMessage(), e.getClass().getSimpleName());
            return false;
        }
    }
}

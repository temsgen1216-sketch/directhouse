package com.directhouse.dto;

import com.directhouse.entity.UserRole;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import java.time.LocalDateTime;

/**
 * DTO for authentication response after successful login.
 * Contains the JWT token and authenticated user information.
 * Returned by the /api/users/login endpoint.
 */
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class AuthResponse {

    /**
     * JWT token for authenticating future requests.
     * Client should include this in the Authorization header: "Bearer <token>"
     */
    private String token;

    /**
     * Type of token (always "Bearer" for JWT tokens).
     * Client uses this with the token to form: "Bearer <token>"
     */
    private String tokenType;

    /**
     * Unique identifier of the authenticated user.
     */
    private Long id;

    /**
     * Full name of the authenticated user.
     */
    private String fullName;

    /**
     * Email address of the authenticated user.
     */
    private String email;

    /**
     * Phone number of the authenticated user.
     */
    private String phoneNumber;

    /**
     * Role of the authenticated user (OWNER, CUSTOMER, or ADMIN).
     */
    private UserRole role;

    /**
     * Timestamp when the user account was created.
     */
    private LocalDateTime createdAt;
}

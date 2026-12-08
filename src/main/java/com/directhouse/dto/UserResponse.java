package com.directhouse.dto;

import com.directhouse.entity.UserRole;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import java.time.LocalDateTime;

/**
 * DTO for user response objects.
 * Contains user data returned to clients after successful operations.
 * Excludes sensitive information like passwords.
 * Used for GET requests and registration/login responses.
 */
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class UserResponse {

    /**
     * Unique identifier of the user.
     */
    private Long id;

    /**
     * Full name of the user.
     */
    private String fullName;

    /**
     * Email address of the user.
     */
    private String email;

    /**
     * Phone number of the user.
     */
    private String phoneNumber;

    /**
     * Role assigned to the user (OWNER, CUSTOMER, or ADMIN).
     */
    private UserRole role;

    /**
     * Timestamp when the user account was created.
     */
    private LocalDateTime createdAt;
}

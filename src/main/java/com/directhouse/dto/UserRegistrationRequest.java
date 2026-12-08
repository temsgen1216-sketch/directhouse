package com.directhouse.dto;

import jakarta.validation.constraints.*;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * DTO for user registration requests.
 * Contains data provided by clients during the signup process.
 * Includes validation rules to ensure data quality before processing.
 *
 * NOTE: Role is not included in this DTO. All new users are assigned CUSTOMER role
 * by default to prevent privilege escalation attacks.
 */
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class UserRegistrationRequest {

    /**
     * Full name of the user.
     * Required and must not be blank.
     */
    @NotBlank(message = "Full name is required")
    @Size(min = 2, max = 100, message = "Full name must be between 2 and 100 characters")
    private String fullName;

    /**
     * Email address of the user.
     * Required, must be a valid email format, and unique.
     */
    @NotBlank(message = "Email is required")
    @Email(message = "Email should be valid")
    private String email;

    /**
     * Password for the user account.
     * Required and must meet minimum length requirement for security.
     */
    @NotBlank(message = "Password is required")
    @Size(min = 6, message = "Password must be at least 6 characters long")
    private String password;

    /**
     * Phone number of the user.
     * Required and must not be blank.
     */
    @NotBlank(message = "Phone number is required")
    @Pattern(regexp = "^[+]?[0-9]{7,15}$", message = "Phone number must be valid (7-15 digits, optionally starting with +)")
    private String phoneNumber;
}

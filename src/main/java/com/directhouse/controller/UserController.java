package com.directhouse.controller;

import com.directhouse.dto.AuthResponse;
import com.directhouse.dto.LoginRequest;
import com.directhouse.dto.UserRegistrationRequest;
import com.directhouse.dto.UserResponse;
import com.directhouse.entity.User;
import com.directhouse.security.JwtService;
import com.directhouse.service.UserService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Optional;

/**
 * REST controller for user-related endpoints.
 * Handles user registration, login, and profile retrieval.
 */
@RestController
@RequestMapping("/api/users")
@Tag(name = "User Management", description = "API endpoints for user registration, login, and profile management")
public class UserController {

    private final UserService userService;
    private final JwtService jwtService;

    /**
     * Constructor injection for UserService and JwtService.
     *
     * @param userService the service for user operations
     * @param jwtService the service for JWT token operations
     */
    public UserController(UserService userService, JwtService jwtService) {
        this.userService = userService;
        this.jwtService = jwtService;
    }

    /**
     * Register a new user.
     * Converts UserRegistrationRequest to User entity, delegates to service, and returns UserResponse.
     * All new users are automatically assigned CUSTOMER role.
     * Password is encoded using BCrypt before storage.
     *
     * @param request the registration request with validation
     * @return ResponseEntity with UserResponse and 201 Created status
     */
    @PostMapping("/register")
    @Operation(summary = "Register a new user", description = "Creates a new user account with CUSTOMER role. No authentication required.")
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "User registered successfully",
                    content = @Content(mediaType = "application/json", schema = @Schema(implementation = UserResponse.class))),
            @ApiResponse(responseCode = "400", description = "Invalid request or email already exists"),
            @ApiResponse(responseCode = "500", description = "Server error")
    })
    public ResponseEntity<UserResponse> register(@Valid @RequestBody UserRegistrationRequest request) {
        // Convert DTO to entity
        User user = new User();
        user.setFullName(request.getFullName());
        user.setEmail(request.getEmail());
        user.setPassword(request.getPassword());
        user.setPhoneNumber(request.getPhoneNumber());
        // Role is NOT set here; UserServiceImpl enforces CUSTOMER role during registration
        
        // Save user via service (performs duplicate email check, password encoding, and role assignment)
        User registeredUser = userService.registerUser(user);
        
        // Convert entity to response (excludes password)
        UserResponse response = convertToResponse(registeredUser);
        
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    /**
     * Login a user with email and password.
     * Verifies credentials using BCrypt password matching.
     * Generates a JWT token for future authenticated requests.
     * Returns AuthResponse containing the token and user information.
     *
     * @param request the login request with validation
     * @return ResponseEntity with AuthResponse (token + user info) and 200 OK status if authenticated
     * @throws SecurityException if credentials are invalid (email or password incorrect)
     */
    @PostMapping("/login")
    @Operation(summary = "Login user", description = "Authenticates user with email and password. Returns JWT token for authenticated requests.")
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Login successful",
                    content = @Content(mediaType = "application/json", schema = @Schema(implementation = AuthResponse.class))),
            @ApiResponse(responseCode = "400", description = "Invalid email or password"),
            @ApiResponse(responseCode = "500", description = "Server error")
    })
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request) {
        // Authenticate user (throws SecurityException if credentials are invalid)
        User authenticatedUser = userService.authenticateUser(request.getEmail(), request.getPassword());
        
        // Generate JWT token for the authenticated user, including their role
        String token = jwtService.generateToken(authenticatedUser.getEmail(), authenticatedUser.getRole().name());
        
        // Build the authentication response with token and user information
        AuthResponse authResponse = new AuthResponse();
        authResponse.setToken(token);
        authResponse.setTokenType("Bearer");
        authResponse.setId(authenticatedUser.getId());
        authResponse.setFullName(authenticatedUser.getFullName());
        authResponse.setEmail(authenticatedUser.getEmail());
        authResponse.setPhoneNumber(authenticatedUser.getPhoneNumber());
        authResponse.setRole(authenticatedUser.getRole());
        authResponse.setCreatedAt(authenticatedUser.getCreatedAt());
        
        return ResponseEntity.ok(authResponse);
    }

    /**
     * Get a user by ID.
     * Retrieves user profile and returns it as UserResponse.
     * Requires valid JWT Bearer token in Authorization header.
     *
     * @param id the user's ID
     * @return ResponseEntity with UserResponse if found, 404 Not Found if not found
     */
    @GetMapping("/{id}")
    @Operation(summary = "Get user by ID", description = "Retrieves user profile by ID. Requires JWT Bearer token authentication.")
    @SecurityRequirement(name = "bearerAuth")
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "User found",
                    content = @Content(mediaType = "application/json", schema = @Schema(implementation = UserResponse.class))),
            @ApiResponse(responseCode = "401", description = "Unauthorized: Missing or invalid JWT token"),
            @ApiResponse(responseCode = "404", description = "User not found"),
            @ApiResponse(responseCode = "500", description = "Server error")
    })
    public ResponseEntity<UserResponse> getUserById(@PathVariable Long id) {
        Optional<User> user = userService.findUserById(id);
        
        if (user.isEmpty()) {
            return ResponseEntity.notFound().build();
        }
        
        UserResponse response = convertToResponse(user.get());
        return ResponseEntity.ok(response);
    }

    /**
     * Convert a User entity to a UserResponse DTO.
     * Ensures the password is never exposed in the response.
     *
     * @param user the user entity to convert
     * @return a UserResponse with all fields except password
     */
    private UserResponse convertToResponse(User user) {
        UserResponse response = new UserResponse();
        response.setId(user.getId());
        response.setFullName(user.getFullName());
        response.setEmail(user.getEmail());
        response.setPhoneNumber(user.getPhoneNumber());
        response.setRole(user.getRole());
        response.setCreatedAt(user.getCreatedAt());
        // Password is intentionally not set
        return response;
    }
}

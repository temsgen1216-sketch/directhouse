package com.directhouse.service.impl;

import com.directhouse.entity.User;
import com.directhouse.entity.UserRole;
import com.directhouse.repository.UserRepository;
import com.directhouse.service.UserService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import java.util.List;
import java.util.Optional;

/**
 * Implementation of UserService.
 * Manages user-related business logic and database operations.
 */
@Service
public class UserServiceImpl implements UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    /**
     * Constructor injection for UserRepository and PasswordEncoder.
     *
     * @param userRepository the repository for user database operations
     * @param passwordEncoder the encoder for secure password hashing
     */
    public UserServiceImpl(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    /**
     * Register a new user.
     * Checks if the email already exists before saving.
     * Encodes the password using BCrypt before storage.
     * Enforces CUSTOMER role to prevent privilege escalation.
     *
     * @param user the user to register
     * @return the saved user with generated ID, hashed password, and creation timestamp
     * @throws IllegalArgumentException if email already exists
     */
    @Override
    public User registerUser(User user) {
        if (userRepository.existsByEmail(user.getEmail())) {
            throw new IllegalArgumentException("Email already exists: " + user.getEmail());
        }

        // Encode password using BCrypt before saving
        String encodedPassword = passwordEncoder.encode(user.getPassword());
        user.setPassword(encodedPassword);

        // SECURITY: Force new users to CUSTOMER role to prevent privilege escalation
        // This rule is enforced at the service layer to prevent bypass attempts
        user.setRole(UserRole.CUSTOMER);

        return userRepository.save(user);
    }

    /**
     * Find a user by their unique ID.
     *
     * @param id the user's ID
     * @return an Optional containing the user if found, or empty if not found
     */
    @Override
    public Optional<User> findUserById(Long id) {
        return userRepository.findById(id);
    }

    /**
     * Find a user by their email address.
     *
     * @param email the user's email
     * @return an Optional containing the user if found, or empty if not found
     */
    @Override
    public Optional<User> findUserByEmail(String email) {
        return userRepository.findByEmail(email);
    }

    /**
     * Retrieve all users from the database.
     *
     * @return a list of all users, empty list if no users exist
     */
    @Override
    public List<User> getAllUsers() {
        return userRepository.findAll();
    }

    /**
     * Authenticate a user using email and raw password.
     * Verifies the password using BCrypt matching.
     * Does not reveal whether the email or password was incorrect.
     *
     * @param email the user's email
     * @param rawPassword the raw password to verify
     * @return the authenticated user if credentials are valid
     * @throws SecurityException if authentication fails (invalid email or password)
     */
    @Override
    public User authenticateUser(String email, String rawPassword) {
        // Find user by email
        Optional<User> userOptional = userRepository.findByEmail(email);

        // Check if user exists
        if (userOptional.isEmpty()) {
            // SECURITY: Do not reveal that email does not exist
            throw new SecurityException("Invalid email or password");
        }

        User user = userOptional.get();

        // Verify password using BCrypt
        if (!passwordEncoder.matches(rawPassword, user.getPassword())) {
            // SECURITY: Do not reveal that password is incorrect
            throw new SecurityException("Invalid email or password");
        }

        // Authentication successful, return the user
        return user;
    }
}


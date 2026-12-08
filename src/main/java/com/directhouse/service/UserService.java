package com.directhouse.service;

import com.directhouse.entity.User;
import java.util.List;
import java.util.Optional;

public interface UserService {

    /**
     * Register a new user.
     * Handles user creation and storage in the database.
     *
     * @param user the user to register
     * @return the saved user with generated ID and creation timestamp
     */
    User registerUser(User user);

    /**
     * Find a user by their unique ID.
     *
     * @param id the user's ID
     * @return an Optional containing the user if found, or empty if not found
     */
    Optional<User> findUserById(Long id);

    /**
     * Find a user by their email address.
     *
     * @param email the user's email
     * @return an Optional containing the user if found, or empty if not found
     */
    Optional<User> findUserByEmail(String email);

    /**
     * Retrieve all users from the database.
     *
     * @return a list of all users, empty list if no users exist
     */
    List<User> getAllUsers();

    /**
     * Authenticate a user using email and raw password.
     * Verifies the password using BCrypt matching.
     *
     * @param email the user's email
     * @param rawPassword the raw password to verify
     * @return an Optional containing the user if authentication succeeds, or empty if it fails
     * @throws SecurityException if email does not exist or password is incorrect
     */
    User authenticateUser(String email, String rawPassword);
}

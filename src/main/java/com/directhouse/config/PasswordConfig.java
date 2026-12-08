package com.directhouse.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Configuration class for password encoding.
 * Defines Spring Beans for secure password hashing using BCrypt.
 */
@Configuration
public class PasswordConfig {

    /**
     * Creates a PasswordEncoder bean using BCryptPasswordEncoder.
     * BCrypt automatically generates a salt and applies multiple rounds of hashing
     * to protect passwords against brute-force attacks.
     *
     * @return a BCryptPasswordEncoder instance
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}

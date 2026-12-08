package com.directhouse.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * OpenAPI Configuration for Direct House Application.
 *
 * Purpose:
 * Configures OpenAPI (Swagger) to support JWT Bearer authentication.
 * Adds an "Authorize" button in Swagger UI for testing authenticated endpoints.
 *
 * What it does:
 * 1. Defines a security scheme called "bearerAuth"
 * 2. Specifies it uses HTTP Bearer tokens with JWT format
 * 3. Makes Swagger UI aware of authentication requirement
 * 4. Adds the Authorize button for user convenience
 */
@Configuration
public class OpenApiConfig {

    /**
     * Configure OpenAPI with JWT Bearer authentication.
     *
     * Flow:
     * 1. Create a new OpenAPI object
     * 2. Configure the Components section (security schemes)
     * 3. Add a SecurityScheme named "bearerAuth"
     * 4. Set type to HTTP (bearer tokens)
     * 5. Set scheme to "bearer" (standard HTTP Bearer scheme)
     * 6. Set bearer format to "JWT" (token type)
     * 7. Add description for user clarity
     * 8. Return the configured OpenAPI
     *
     * @return configured OpenAPI instance
     */
    @Bean
    public OpenAPI customOpenAPI() {
        return new OpenAPI()
                .components(new Components()
                        .addSecuritySchemes("bearerAuth",
                                new SecurityScheme()
                                        .type(SecurityScheme.Type.HTTP)
                                        .scheme("bearer")
                                        .bearerFormat("JWT")
                                        .description("JWT Bearer token for authentication")
                        )
                );
    }
}

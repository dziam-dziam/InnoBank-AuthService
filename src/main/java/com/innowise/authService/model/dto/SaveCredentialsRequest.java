package com.innowise.authService.model.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record SaveCredentialsRequest(
        @NotNull Long userId,
        @NotBlank @Size(min = 3, max = 50) String login,
        @NotBlank @Size(min = 8, max = 100) String password
) {
}

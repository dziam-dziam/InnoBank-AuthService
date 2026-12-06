package com.innowise.authService.model.dto;

import jakarta.validation.constraints.NotBlank;

public record ValidateRequest(
        @NotBlank String token) {
}

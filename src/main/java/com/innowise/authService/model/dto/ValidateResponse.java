package com.innowise.authService.model.dto;

import com.innowise.authService.model.Role;

public record ValidateResponse(
        boolean valid,
        Long userId,
        Role role
) {
}

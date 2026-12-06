package com.innowise.authService.model.dto;

public record TokenResponse(
        String accessToken,
        String refreshToken) {
}

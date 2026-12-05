package com.innowise.authService.service;

import com.innowise.authService.model.Role;
import io.jsonwebtoken.Claims;

public interface JWTService {
    String generateAccessToken(Long userId, Role role);

    String generateRefreshToken(Long userId, Role role);

    Claims parse(String token);

    boolean isValid(String token);
}

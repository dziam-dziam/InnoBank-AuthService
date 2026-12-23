package com.innowise.authService.service;

import com.innowise.authService.model.Role;
import io.jsonwebtoken.Claims;

import java.util.UUID;

public interface JwtService {

    /** The key pair is generated on every start, so its id changes too and other services know to fetch the new key. */
    String KEY_ID = UUID.randomUUID().toString();
    String ROLE_CLAIM = "role";
    String TYPE_CLAIM = "type";
    String ACCESS_TYPE = "access";
    String REFRESH_TYPE = "refresh";

    String generateAccessToken(Long userId, Role role);

    String generateRefreshToken(Long userId, Role role);

    Claims parse(String token);

    boolean isValid(String token);
}

package com.innowise.authService.service.impl;

import com.innowise.authService.config.JwtProperties;
import com.innowise.authService.model.Role;
import com.innowise.authService.service.JwtService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.security.SignatureException;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JwtServiceImplTest {

    private static final Duration ACCESS_TTL = Duration.ofMinutes(15);
    private static final Duration REFRESH_TTL = Duration.ofDays(7);

    private final String secret = randomSecret();
    private final JwtServiceImpl jwtService = new JwtServiceImpl(
            new JwtProperties(secret, ACCESS_TTL, REFRESH_TTL));

    @Test
    void generateAccessToken_containsUserIdRoleAndAccessType() {
        String token = jwtService.generateAccessToken(42L, Role.USER);

        Claims claims = jwtService.parse(token);

        assertEquals("42", claims.getSubject());
        assertEquals("USER", claims.get(JwtService.ROLE_CLAIM, String.class));
        assertEquals(JwtService.ACCESS_TYPE, claims.get(JwtService.TYPE_CLAIM, String.class));
    }

    @Test
    void generateRefreshToken_hasRefreshType() {
        String token = jwtService.generateRefreshToken(7L, Role.ADMIN);

        Claims claims = jwtService.parse(token);

        assertEquals("7", claims.getSubject());
        assertEquals("ADMIN", claims.get(JwtService.ROLE_CLAIM, String.class));
        assertEquals(JwtService.REFRESH_TYPE, claims.get(JwtService.TYPE_CLAIM, String.class));
    }

    @Test
    void isValid_returnsTrueForFreshToken() {
        String token = jwtService.generateAccessToken(42L, Role.USER);

        assertTrue(jwtService.isValid(token));
    }

    @Test
    void expiredToken_isRejected() {
        JwtServiceImpl expiringService = new JwtServiceImpl(
                new JwtProperties(secret, Duration.ofSeconds(-1), REFRESH_TTL));
        String expiredToken = expiringService.generateAccessToken(42L, Role.USER);

        assertThrows(ExpiredJwtException.class, () -> jwtService.parse(expiredToken));
        assertFalse(jwtService.isValid(expiredToken));
    }

    @Test
    void tokenSignedWithOtherKey_isRejected() {
        JwtServiceImpl otherService = new JwtServiceImpl(
                new JwtProperties(randomSecret(), ACCESS_TTL, REFRESH_TTL));
        String foreignToken = otherService.generateAccessToken(42L, Role.USER);

        assertThrows(SignatureException.class, () -> jwtService.parse(foreignToken));
        assertFalse(jwtService.isValid(foreignToken));
    }

    @Test
    void isValid_returnsFalseForGarbageAndEmptyToken() {
        assertFalse(jwtService.isValid("not.a.token"));
        assertFalse(jwtService.isValid(""));
        assertFalse(jwtService.isValid(null));
    }

    private static String randomSecret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }
}

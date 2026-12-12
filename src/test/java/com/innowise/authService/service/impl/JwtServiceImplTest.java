package com.innowise.authService.service.impl;

import com.innowise.authService.config.JwtProperties;
import com.innowise.authService.model.Role;
import com.innowise.authService.service.JwtService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwsHeader;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.SignatureException;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JwtServiceImplTest {

    private static final Duration ACCESS_TTL = Duration.ofMinutes(15);
    private static final Duration REFRESH_TTL = Duration.ofDays(7);

    private final KeyPair keyPair = generateKeyPair();
    private final JwtServiceImpl jwtService = new JwtServiceImpl(
            new JwtProperties(ACCESS_TTL, REFRESH_TTL), keyPair);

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
    void token_isSignedWithRs256AndHasKeyId() {
        String token = jwtService.generateAccessToken(42L, Role.USER);

        JwsHeader header = Jwts.parser()
                .verifyWith(keyPair.getPublic())
                .build()
                .parseSignedClaims(token)
                .getHeader();

        assertEquals("RS256", header.getAlgorithm());
        assertEquals(JwtService.KEY_ID, header.getKeyId());
    }

    @Test
    void isValid_returnsTrueForFreshToken() {
        String token = jwtService.generateAccessToken(42L, Role.USER);

        assertTrue(jwtService.isValid(token));
    }

    @Test
    void expiredToken_isRejected() {
        JwtServiceImpl expiringService = new JwtServiceImpl(
                new JwtProperties(Duration.ofSeconds(-1), REFRESH_TTL), keyPair);
        String expiredToken = expiringService.generateAccessToken(42L, Role.USER);

        assertThrows(ExpiredJwtException.class, () -> jwtService.parse(expiredToken));
        assertFalse(jwtService.isValid(expiredToken));
    }

    @Test
    void tokenSignedWithOtherKey_isRejected() {
        JwtServiceImpl otherService = new JwtServiceImpl(
                new JwtProperties(ACCESS_TTL, REFRESH_TTL), generateKeyPair());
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

    private static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
    }
}

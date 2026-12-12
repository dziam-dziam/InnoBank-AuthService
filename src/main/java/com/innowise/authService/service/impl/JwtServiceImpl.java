package com.innowise.authService.service.impl;

import com.innowise.authService.config.JwtProperties;
import com.innowise.authService.model.Role;
import com.innowise.authService.service.JwtService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import org.springframework.stereotype.Service;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

@Service
public class JwtServiceImpl implements JwtService {

    private final PrivateKey privateKey;
    private final PublicKey publicKey;
    private final Duration accessExpiration;
    private final Duration refreshExpiration;

    public JwtServiceImpl(JwtProperties properties, KeyPair keyPair) {
        this.privateKey = keyPair.getPrivate();
        this.publicKey = keyPair.getPublic();
        this.accessExpiration = properties.accessExpiration();
        this.refreshExpiration = properties.refreshExpiration();
    }

    @Override
    public String generateAccessToken(Long userId, Role role) {
        return buildToken(userId, role, ACCESS_TYPE, accessExpiration);
    }

    @Override
    public String generateRefreshToken(Long userId, Role role) {
        return buildToken(userId, role, REFRESH_TYPE, refreshExpiration);
    }

    @Override
    public Claims parse(String token) {
        return Jwts.parser()
                .verifyWith(publicKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    @Override
    public boolean isValid(String token) {
        try {
            parse(token);
            return true;
        } catch (JwtException | IllegalArgumentException e) {
            return false;
        }
    }

    private String buildToken(Long userId, Role role, String type, Duration ttl) {
        Instant now = Instant.now();
        return Jwts.builder()
                .header().keyId(KEY_ID).and()
                .subject(userId.toString())
                .claim(ROLE_CLAIM, role.name())
                .claim(TYPE_CLAIM, type)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(ttl)))
                .signWith(privateKey, Jwts.SIG.RS256)
                .compact();
    }
}

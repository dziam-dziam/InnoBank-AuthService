package com.innowise.authService.service.impl;

import com.innowise.authService.exception.CredentialsAlreadyExistsException;
import com.innowise.authService.model.Role;
import com.innowise.authService.model.dto.*;
import com.innowise.authService.model.entity.UserCredentials;
import com.innowise.authService.repository.UserCredentialsRepository;
import com.innowise.authService.service.AuthService;
import com.innowise.authService.service.JwtService;
import io.jsonwebtoken.Claims;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthServiceImpl implements AuthService {

    private final UserCredentialsRepository repository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    @Override
    public void saveCredentials(SaveCredentialsRequest request) {
        if (repository.existsByLogin(request.login())) {
            throw new CredentialsAlreadyExistsException("Login is already taken");
        }
        if (repository.existsByUserId(request.userId())) {
            throw new CredentialsAlreadyExistsException("Credentials for this user already exist");
        }

        UserCredentials credentials = new UserCredentials();
        credentials.setUserId(request.userId());
        credentials.setLogin(request.login());
        credentials.setPasswordHash(passwordEncoder.encode(request.password()));
        credentials.setRole(Role.USER);

        repository.save(credentials);
    }

    @Override
    public TokenResponse login(LoginRequest request) {
        UserCredentials credentials = repository.findByLogin(request.login())
                .orElseThrow(() -> new BadCredentialsException("Invalid login or password"));

        if (!passwordEncoder.matches(request.password(), credentials.getPasswordHash())) {
            throw new BadCredentialsException("Invalid login or password");
        }

        return new TokenResponse(
                jwtService.generateAccessToken(credentials.getUserId(), credentials.getRole()),
                jwtService.generateRefreshToken(credentials.getUserId(), credentials.getRole())
        );
    }

    @Override
    public TokenResponse refresh(RefreshRequest request) {
        String refreshToken = request.refreshToken();

        if (!jwtService.isValid(refreshToken)) {
            throw new BadCredentialsException("Invalid refresh token");
        }

        Claims claims = jwtService.parse(refreshToken);
        if (!JwtService.REFRESH_TYPE.equals(claims.get(JwtService.TYPE_CLAIM, String.class))) {
            throw new BadCredentialsException("Invalid refresh token");
        }

        Long userId = Long.valueOf(claims.getSubject());
        Role role = Role.valueOf(claims.get(JwtService.ROLE_CLAIM, String.class));

        return new TokenResponse(jwtService.generateAccessToken(userId, role), refreshToken);
    }

    @Override
    public ValidateResponse validate(ValidateRequest request) {
        String token = request.token();

        if (!jwtService.isValid(token)) {
            return new ValidateResponse(false, null, null);
        }

        Claims claims = jwtService.parse(token);
        if (!JwtService.ACCESS_TYPE.equals(claims.get(JwtService.TYPE_CLAIM, String.class))) {
            return new ValidateResponse(false, null, null);
        }

        Long userId = Long.valueOf(claims.getSubject());
        Role role = Role.valueOf(claims.get(JwtService.ROLE_CLAIM, String.class));

        return new ValidateResponse(true, userId, role);
    }
}

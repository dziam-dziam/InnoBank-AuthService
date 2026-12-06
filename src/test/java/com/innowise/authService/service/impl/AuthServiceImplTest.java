package com.innowise.authService.service.impl;

import com.innowise.authService.exception.CredentialsAlreadyExistsException;
import com.innowise.authService.model.Role;
import com.innowise.authService.model.dto.LoginRequest;
import com.innowise.authService.model.dto.RefreshRequest;
import com.innowise.authService.model.dto.SaveCredentialsRequest;
import com.innowise.authService.model.dto.TokenResponse;
import com.innowise.authService.model.dto.ValidateRequest;
import com.innowise.authService.model.dto.ValidateResponse;
import com.innowise.authService.model.entity.UserCredentials;
import com.innowise.authService.repository.UserCredentialsRepository;
import com.innowise.authService.service.JwtService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthServiceImplTest {

    @Mock
    private UserCredentialsRepository repository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private JwtService jwtService;

    @InjectMocks
    private AuthServiceImpl authService;

    // ---------- saveCredentials ----------

    @Test
    void saveCredentials_savesHashedPasswordWithUserRole() {
        SaveCredentialsRequest request = new SaveCredentialsRequest(1L, "ania", "Tajne123!");
        when(repository.existsByLogin("ania")).thenReturn(false);
        when(repository.existsByUserId(1L)).thenReturn(false);
        when(passwordEncoder.encode("Tajne123!")).thenReturn("hashed");

        authService.saveCredentials(request);

        ArgumentCaptor<UserCredentials> captor = ArgumentCaptor.forClass(UserCredentials.class);
        verify(repository).save(captor.capture());
        UserCredentials saved = captor.getValue();
        assertEquals(1L, saved.getUserId());
        assertEquals("ania", saved.getLogin());
        assertEquals("hashed", saved.getPasswordHash());
        assertEquals(Role.USER, saved.getRole());
    }

    @Test
    void saveCredentials_throwsWhenLoginTaken() {
        SaveCredentialsRequest request = new SaveCredentialsRequest(1L, "ania", "Tajne123!");
        when(repository.existsByLogin("ania")).thenReturn(true);

        assertThrows(CredentialsAlreadyExistsException.class, () -> authService.saveCredentials(request));
        verify(repository, never()).save(any());
    }

    @Test
    void saveCredentials_throwsWhenUserIdTaken() {
        SaveCredentialsRequest request = new SaveCredentialsRequest(1L, "ania", "Tajne123!");
        when(repository.existsByLogin("ania")).thenReturn(false);
        when(repository.existsByUserId(1L)).thenReturn(true);

        assertThrows(CredentialsAlreadyExistsException.class, () -> authService.saveCredentials(request));
        verify(repository, never()).save(any());
    }

    // ---------- login ----------

    @Test
    void login_returnsTokensForCorrectCredentials() {
        UserCredentials credentials = credentials(1L, "ania", "hashed", Role.USER);
        when(repository.findByLogin("ania")).thenReturn(Optional.of(credentials));
        when(passwordEncoder.matches("Tajne123!", "hashed")).thenReturn(true);
        when(jwtService.generateAccessToken(1L, Role.USER)).thenReturn("access-token");
        when(jwtService.generateRefreshToken(1L, Role.USER)).thenReturn("refresh-token");

        TokenResponse response = authService.login(new LoginRequest("ania", "Tajne123!"));

        assertEquals("access-token", response.accessToken());
        assertEquals("refresh-token", response.refreshToken());
    }

    @Test
    void login_throwsWhenLoginNotFound() {
        when(repository.findByLogin("nobody")).thenReturn(Optional.empty());

        assertThrows(BadCredentialsException.class,
                () -> authService.login(new LoginRequest("nobody", "Tajne123!")));
    }

    @Test
    void login_throwsWhenPasswordWrong() {
        UserCredentials credentials = credentials(1L, "ania", "hashed", Role.USER);
        when(repository.findByLogin("ania")).thenReturn(Optional.of(credentials));
        when(passwordEncoder.matches("wrong", "hashed")).thenReturn(false);

        assertThrows(BadCredentialsException.class,
                () -> authService.login(new LoginRequest("ania", "wrong")));
        verify(jwtService, never()).generateAccessToken(any(), any());
    }

    // ---------- refresh ----------

    @Test
    void refresh_returnsNewAccessTokenAndSameRefreshToken() {
        when(jwtService.isValid("refresh-token")).thenReturn(true);
        when(jwtService.parse("refresh-token")).thenReturn(claims(1L, Role.USER, JwtService.REFRESH_TYPE));
        when(jwtService.generateAccessToken(1L, Role.USER)).thenReturn("new-access-token");

        TokenResponse response = authService.refresh(new RefreshRequest("refresh-token"));

        assertEquals("new-access-token", response.accessToken());
        assertEquals("refresh-token", response.refreshToken());
    }

    @Test
    void refresh_throwsForAccessToken() {
        when(jwtService.isValid("access-token")).thenReturn(true);
        when(jwtService.parse("access-token")).thenReturn(claims(1L, Role.USER, JwtService.ACCESS_TYPE));

        assertThrows(BadCredentialsException.class,
                () -> authService.refresh(new RefreshRequest("access-token")));
        verify(jwtService, never()).generateAccessToken(any(), any());
    }

    @Test
    void refresh_throwsForInvalidToken() {
        when(jwtService.isValid("garbage")).thenReturn(false);

        assertThrows(BadCredentialsException.class,
                () -> authService.refresh(new RefreshRequest("garbage")));
    }

    // ---------- validate ----------

    @Test
    void validate_returnsUserDataForAccessToken() {
        when(jwtService.isValid("access-token")).thenReturn(true);
        when(jwtService.parse("access-token")).thenReturn(claims(42L, Role.ADMIN, JwtService.ACCESS_TYPE));

        ValidateResponse response = authService.validate(new ValidateRequest("access-token"));

        assertTrue(response.valid());
        assertEquals(42L, response.userId());
        assertEquals(Role.ADMIN, response.role());
    }

    @Test
    void validate_returnsInvalidForRefreshToken() {
        when(jwtService.isValid("refresh-token")).thenReturn(true);
        when(jwtService.parse("refresh-token")).thenReturn(claims(42L, Role.USER, JwtService.REFRESH_TYPE));

        ValidateResponse response = authService.validate(new ValidateRequest("refresh-token"));

        assertFalse(response.valid());
        assertNull(response.userId());
        assertNull(response.role());
    }

    @Test
    void validate_returnsInvalidForInvalidToken() {
        when(jwtService.isValid("garbage")).thenReturn(false);

        ValidateResponse response = authService.validate(new ValidateRequest("garbage"));

        assertFalse(response.valid());
    }

    // ---------- helpers ----------

    private static UserCredentials credentials(Long userId, String login, String passwordHash, Role role) {
        UserCredentials credentials = new UserCredentials();
        credentials.setUserId(userId);
        credentials.setLogin(login);
        credentials.setPasswordHash(passwordHash);
        credentials.setRole(role);
        return credentials;
    }

    private static Claims claims(Long userId, Role role, String type) {
        return Jwts.claims()
                .subject(userId.toString())
                .add(JwtService.ROLE_CLAIM, role.name())
                .add(JwtService.TYPE_CLAIM, type)
                .build();
    }
}

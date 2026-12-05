package com.innowise.authService.service;

import com.innowise.authService.model.dto.*;

public interface AuthService {

    void saveCredentials(SaveCredentialsRequest request);

    TokenResponse login(LoginRequest request);

    TokenResponse refresh(RefreshRequest request);

    ValidateResponse validate(ValidateRequest request);
}

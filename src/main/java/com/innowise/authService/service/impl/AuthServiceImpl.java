package com.innowise.authService.service.impl;

import com.innowise.authService.model.dto.*;
import com.innowise.authService.service.AuthService;
import org.springframework.stereotype.Service;

@Service
public class AuthServiceImpl implements AuthService {
    @Override
    public void saveCredentials(SaveCredentialsRequest request) {

    }

    @Override
    public TokenResponse login(LoginRequest request) {
        return null;
    }

    @Override
    public TokenResponse refresh(RefreshRequest request) {
        return null;
    }

    @Override
    public ValidateResponse validate(ValidateRequest request) {
        return null;
    }
}

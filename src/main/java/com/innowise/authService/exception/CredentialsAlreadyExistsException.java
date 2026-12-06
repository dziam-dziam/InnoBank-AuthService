package com.innowise.authService.exception;

public class CredentialsAlreadyExistsException extends RuntimeException {

    public CredentialsAlreadyExistsException(String message) {
        super(message);
    }
}
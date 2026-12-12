package com.innowise.authService.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.security.KeyPair;

@RestController
@RequiredArgsConstructor
public class JwksController {

    private final KeyPair keyPair;

    @GetMapping("/.well-known/jwks")
}

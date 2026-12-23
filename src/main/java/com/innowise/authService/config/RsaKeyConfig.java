package com.innowise.authService.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;

@Configuration
public class RsaKeyConfig {

    @Bean
    public KeyPair jwtKeyPair(){
        try{
            KeyPairGenerator pairGenerator = KeyPairGenerator.getInstance("RSA");
            pairGenerator.initialize(2048);
            return pairGenerator.generateKeyPair();
        }
         catch (NoSuchAlgorithmException exception) {
            throw new RuntimeException(exception);
        }
    }
}

package com.innowise.authService.controller;

import com.innowise.authService.service.JwtService;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class JwksControllerTest {

    private final KeyPair keyPair = generateKeyPair();
    private final JwksController controller = new JwksController(keyPair);

    @Test
    void jwks_containsOneRsaSigningKeyWithKeyId() {
        Map<String, Object> jwk = singleKey(controller.jwks());

        assertEquals("RSA", jwk.get("kty"));
        assertEquals("sig", jwk.get("use"));
        assertEquals("RS256", jwk.get("alg"));
        assertEquals(JwtService.KEY_ID, jwk.get("kid"));
    }

    @Test
    void jwks_modulusAndExponentMatchPublicKey() {
        RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
        Map<String, Object> jwk = singleKey(controller.jwks());

        assertEquals(publicKey.getModulus(), decode((String) jwk.get("n")));
        assertEquals(publicKey.getPublicExponent(), decode((String) jwk.get("e")));
    }

    @Test
    void jwks_usesBase64UrlWithoutPaddingAndHasNoPrivateParts() {
        Map<String, Object> jwk = singleKey(controller.jwks());
        String modulus = (String) jwk.get("n");

        assertFalse(modulus.contains("="));
        assertFalse(modulus.contains("+"));
        assertFalse(modulus.contains("/"));
        assertFalse(jwk.containsKey("d"));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> singleKey(Map<String, Object> jwks) {
        List<Map<String, Object>> keys = (List<Map<String, Object>>) jwks.get("keys");
        assertEquals(1, keys.size());
        return keys.get(0);
    }

    private static BigInteger decode(String base64Url) {
        return new BigInteger(1, Base64.getUrlDecoder().decode(base64Url));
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

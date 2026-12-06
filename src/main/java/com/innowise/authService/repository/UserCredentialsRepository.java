package com.innowise.authService.repository;

import com.innowise.authService.model.entity.UserCredentials;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface UserCredentialsRepository extends JpaRepository<UserCredentials, Long> {

    Optional<UserCredentials> findByLogin(String login);

    boolean existsByLogin(String login);

    boolean existsByUserId(Long userId);
}

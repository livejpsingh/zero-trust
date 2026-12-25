package com.zerotrust.governance.service;

import org.keycloak.OAuth2Constants;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.KeycloakBuilder;
import org.keycloak.representations.idm.RoleRepresentation;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * Synchronizes temporary JIT role grants and expirations with Keycloak.
 */
@Service
public class KeycloakRoleSyncService {

    private static final Logger log = LoggerFactory.getLogger(KeycloakRoleSyncService.class);

    private final String serverUrl;
    private final String realm;
    private final String clientId;
    private final String clientSecret;

    public KeycloakRoleSyncService(
            @Value("${zerotrust.keycloak.server-url}") String serverUrl,
            @Value("${zerotrust.keycloak.realm}") String realm,
            @Value("${zerotrust.keycloak.client-id}") String clientId,
            @Value("${zerotrust.keycloak.client-secret}") String clientSecret
    ) {
        this.serverUrl = serverUrl;
        this.realm = realm;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
    }

    public void assignRealmRole(String userId, String roleName) {
        try (Keycloak kc = buildClient()) {
            RoleRepresentation role = kc.realm(realm).roles().get(roleName).toRepresentation();
            kc.realm(realm).users().get(userId).roles().realmLevel().add(List.of(role));
            log.info("Assigned Keycloak role {} to user {}", roleName, userId);
        } catch (Exception ex) {
            log.warn("Keycloak role assignment failed for user {} role {}: {}", userId, roleName, ex.getMessage());
        }
    }

    public void revokeRealmRole(String userId, String roleName) {
        try (Keycloak kc = buildClient()) {
            RoleRepresentation role = kc.realm(realm).roles().get(roleName).toRepresentation();
            kc.realm(realm).users().get(userId).roles().realmLevel().remove(List.of(role));
            log.info("Revoked Keycloak role {} from user {}", roleName, userId);
        } catch (Exception ex) {
            log.warn("Keycloak role revocation failed for user {} role {}: {}", userId, roleName, ex.getMessage());
        }
    }

    private Keycloak buildClient() {
        return KeycloakBuilder.builder()
                .serverUrl(serverUrl)
                .realm(realm)
                .grantType(OAuth2Constants.CLIENT_CREDENTIALS)
                .clientId(clientId)
                .clientSecret(clientSecret)
                .build();
    }
}

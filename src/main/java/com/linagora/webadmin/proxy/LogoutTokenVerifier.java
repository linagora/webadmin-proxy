/********************************************************************
 *  Webadmin Proxy                                                   *
 *                                                                   *
 *  Copyright (C) 2025 Linagora                                      *
 *                                                                   *
 *  This program is free software: you can redistribute it and/or   *
 *  modify it under the terms of the GNU Affero General Public       *
 *  License as published by the Free Software Foundation, either     *
 *  version 3 of the License, or (at your option) any later version. *
 *                                                                   *
 *  https://www.gnu.org/licenses/agpl-3.0.en.html                   *
 ********************************************************************/
package com.linagora.webadmin.proxy;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import jakarta.inject.Inject;

import org.apache.james.jwt.MissingOrInvalidKeyException;
import org.apache.james.jwt.PublicKeyProvider;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.annotations.VisibleForTesting;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Header;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.ProtectedHeader;
import io.jsonwebtoken.UnsupportedJwtException;

/**
 * Validates logout tokens as OpenID Connect Back-Channel Logout 1.0 section 2.6 requires: signature against the
 * keys of the provider, issuer, audience, dates, logout event, and no nonce.
 */
public class LogoutTokenVerifier {

    private static final String LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";
    private static final Duration CLOCK_SKEW = Duration.ofMinutes(1);
    private static final Duration MAX_AGE = Duration.ofMinutes(10);

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private record Provider(String issuer, JwtParser parser, Set<String> audiences) {
    }

    private final List<Provider> providers;
    private final Clock clock;

    @Inject
    public LogoutTokenVerifier(WebAdminProxyConfiguration configuration) {
        this(configuration, Clock.systemUTC());
    }

    @VisibleForTesting
    LogoutTokenVerifier(WebAdminProxyConfiguration configuration, Clock clock) {
        this.clock = clock;
        this.providers = configuration.oidcProviders().entrySet().stream()
            .flatMap(provider -> provider.getValue().backchannelLogout().stream()
                .map(logout -> new Provider(logout.issuer(), parser(logout, clock), audiences(configuration, provider.getKey()))))
            .toList();
    }

    /**
     * False when no provider declares its keys: the token can then not be verified.
     */
    public boolean isConfigured() {
        return !providers.isEmpty();
    }

    /**
     * @throws IllegalArgumentException when no configured provider issued this token as a valid logout token
     * @throws MissingOrInvalidKeyException when none did, but the keys of one of them are unavailable
     */
    public Claims verify(String logoutToken) {
        Optional<MissingOrInvalidKeyException> unavailableKeys = Optional.empty();
        for (Provider provider : claimedIssuers(logoutToken)) {
            try {
                Optional<Claims> claims = verify(provider, logoutToken);
                if (claims.isPresent()) {
                    return claims.get();
                }
            } catch (MissingOrInvalidKeyException e) {
                unavailableKeys = Optional.of(e);
            }
        }
        if (unavailableKeys.isPresent()) {
            throw unavailableKeys.get();
        }
        throw new IllegalArgumentException("the token is not a valid logout token of a configured provider");
    }

    /**
     * Only the providers the token claims to come from are asked for their keys: a token naming no configured issuer
     * is refused without any request to a provider.
     */
    private List<Provider> claimedIssuers(String logoutToken) {
        Optional<String> issuer = unverifiedIssuer(logoutToken);
        return providers.stream()
            .filter(provider -> issuer.equals(Optional.of(provider.issuer())))
            .toList();
    }

    /**
     * Read before any verification, only to select the provider whose keys verify the token.
     */
    private static Optional<String> unverifiedIssuer(String logoutToken) {
        String[] parts = logoutToken.split("\\.", -1);
        if (parts.length != 3) {
            return Optional.empty();
        }
        try {
            JsonNode payload = MAPPER.readTree(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8));
            return Optional.ofNullable(payload)
                .map(node -> node.get("iss"))
                .filter(JsonNode::isTextual)
                .map(JsonNode::asText);
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    private Optional<Claims> verify(Provider provider, String logoutToken) {
        try {
            return Optional.of(provider.parser().parseSignedClaims(logoutToken).getPayload())
                .filter(claims -> isLogoutTokenFor(provider, claims));
        } catch (JwtException e) {
            return Optional.empty();
        }
    }

    private boolean isLogoutTokenFor(Provider provider, Claims claims) {
        return claims.getAudience() != null
            && claims.getAudience().stream().anyMatch(provider.audiences()::contains)
            && isRecent(claims.getIssuedAt())
            && claims.get("events") instanceof Map<?, ?> events
            && events.containsKey(LOGOUT_EVENT)
            && !claims.containsKey("nonce");
    }

    /**
     * {@code exp} is checked by the parser when present, but providers may leave it out: {@code iat} is required.
     */
    private boolean isRecent(Date issuedAt) {
        return issuedAt != null
            && !issuedAt.toInstant().isAfter(clock.instant().plus(CLOCK_SKEW))
            && !issuedAt.toInstant().isBefore(clock.instant().minus(MAX_AGE));
    }

    /**
     * A logout token is issued to the client that logged in: its audience is a client id.
     */
    private static Set<String> audiences(WebAdminProxyConfiguration configuration, String provider) {
        return Stream.concat(
                configuration.oidcProviders().get(provider).audiences().stream(),
                configuration.clients().stream()
                    .filter(client -> client.getValue().oidcProvider().equals(provider))
                    .map(Map.Entry::getKey))
            .collect(Collectors.toUnmodifiableSet());
    }

    /**
     * Only public keys are ever located, so jjwt refuses the symmetric algorithms, and {@code parseSignedClaims}
     * refuses the unsigned tokens.
     */
    private static JwtParser parser(BackchannelLogoutConfiguration configuration, Clock clock) {
        PublicKeyProvider keys = new CachedJwksKeys(configuration.jwksUrl(), configuration.jwksCache(), clock);
        return Jwts.parser()
            .keyLocator(header -> locateKey(keys, header))
            .requireIssuer(configuration.issuer())
            .clock(() -> Date.from(clock.instant()))
            .clockSkewSeconds(CLOCK_SKEW.toSeconds())
            .zip().clear().and()
            .build();
    }

    private static Key locateKey(PublicKeyProvider keys, Header header) {
        if (!(header instanceof ProtectedHeader protectedHeader)) {
            throw new UnsupportedJwtException("Unsigned logout token");
        }
        if (protectedHeader.getKeyId() != null) {
            return keys.get(protectedHeader.getKeyId())
                .orElseThrow(() -> new UnsupportedJwtException("Unknown key"));
        }
        // Without kid, the key is only known when the provider publishes a single one
        List<? extends Key> published = keys.get();
        if (published.size() != 1) {
            throw new UnsupportedJwtException("The logout token names no key");
        }
        return published.getFirst();
    }
}

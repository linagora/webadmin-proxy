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

import java.net.URL;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

import org.apache.james.jwt.MissingOrInvalidKeyException;
import org.apache.james.jwt.PublicKeyProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.auth0.jwk.InvalidPublicKeyException;
import com.auth0.jwk.Jwk;
import com.auth0.jwk.JwkException;
import com.auth0.jwk.UrlJwkProvider;
import com.google.common.annotations.VisibleForTesting;

/**
 * The keys an OIDC provider publishes on its JWKS endpoint, fetched with timeouts, kept for {@link #MAX_AGE} and fetched
 * again at most once per {@link #MIN_REFRESH_INTERVAL}, whatever the requests ask for: an unknown {@code kid} costs at
 * most one fetch per interval, and an unavailable endpoint neither blocks the threads nor receives every request.
 */
class CachedJwksKeys implements PublicKeyProvider {

    private static final Logger LOGGER = LoggerFactory.getLogger(CachedJwksKeys.class);

    static final Duration MAX_AGE = Duration.ofHours(1);
    static final Duration MIN_REFRESH_INTERVAL = Duration.ofSeconds(30);
    static final Duration TIMEOUT = Duration.ofSeconds(5);

    private record Fetched(List<PublicKey> all, Map<String, PublicKey> byKeyId) {
    }

    private final UrlJwkProvider endpoint;
    private final Clock clock;
    private Optional<Fetched> keys = Optional.empty();
    private Optional<Instant> lastAttempt = Optional.empty();
    private Optional<Instant> lastSuccess = Optional.empty();

    CachedJwksKeys(URL jwksUrl, Clock clock) {
        this(jwksUrl, clock, TIMEOUT);
    }

    @VisibleForTesting
    CachedJwksKeys(URL jwksUrl, Clock clock, Duration timeout) {
        this.endpoint = new UrlJwkProvider(jwksUrl, Math.toIntExact(timeout.toMillis()), Math.toIntExact(timeout.toMillis()));
        this.clock = clock;
    }

    @Override
    public synchronized List<PublicKey> get() {
        if (isExpired()) {
            refreshIfAllowed();
        }
        return available().all();
    }

    @Override
    public synchronized Optional<PublicKey> get(String kid) {
        if (isExpired() || !keys.map(fetched -> fetched.byKeyId().containsKey(kid)).orElse(false)) {
            refreshIfAllowed();
        }
        return Optional.ofNullable(available().byKeyId().get(kid));
    }

    private Fetched available() {
        return keys.orElseThrow(MissingOrInvalidKeyException::new);
    }

    private boolean isExpired() {
        return lastSuccess.map(instant -> !clock.instant().isBefore(instant.plus(MAX_AGE))).orElse(true);
    }

    private void refreshIfAllowed() {
        Instant now = clock.instant();
        if (lastAttempt.map(instant -> now.isBefore(instant.plus(MIN_REFRESH_INTERVAL))).orElse(false)) {
            return;
        }
        lastAttempt = Optional.of(now);
        try {
            keys = Optional.of(fetch());
            lastSuccess = Optional.of(now);
        } catch (JwkException | RuntimeException e) {
            // The keys fetched before, if any, remain usable until the endpoint answers again
            LOGGER.warn("Cannot fetch the keys of the OIDC provider", e);
        }
    }

    private Fetched fetch() throws JwkException {
        List<Jwk> published = endpoint.getAll();
        Map<String, PublicKey> byKeyId = published.stream()
            .filter(jwk -> jwk.getId() != null)
            .flatMap(jwk -> publicKey(jwk).map(key -> Map.entry(jwk.getId(), key)).stream())
            .collect(Collectors.toUnmodifiableMap(Map.Entry::getKey, Map.Entry::getValue, (first, second) -> first));
        List<PublicKey> all = published.stream()
            .flatMap(jwk -> publicKey(jwk).stream())
            .toList();
        return new Fetched(all, byKeyId);
    }

    /**
     * A key jjwt cannot use, for instance of an unsupported type, is left out rather than hiding the others.
     */
    private static Optional<PublicKey> publicKey(Jwk jwk) {
        try {
            return Optional.of(jwk.getPublicKey());
        } catch (InvalidPublicKeyException e) {
            return Optional.empty();
        }
    }
}

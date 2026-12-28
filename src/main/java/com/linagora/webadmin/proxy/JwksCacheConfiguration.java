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

import java.time.Duration;

/**
 * How the keys of an OIDC provider are cached: kept for {@code maxAge}, fetched again at most once per
 * {@code minRefreshInterval}, each fetch bounded by {@code timeout}.
 */
public record JwksCacheConfiguration(Duration maxAge, Duration minRefreshInterval, Duration timeout) {

    public static final JwksCacheConfiguration DEFAULT = new JwksCacheConfiguration(
        Duration.ofHours(1), Duration.ofSeconds(30), Duration.ofSeconds(5));

    public JwksCacheConfiguration {
        requirePositive(maxAge, "oidc.jwks.cache.max.age");
        requirePositive(minRefreshInterval, "oidc.jwks.refresh.min.interval");
        requirePositive(timeout, "oidc.jwks.timeout");
        if (minRefreshInterval.compareTo(maxAge) > 0) {
            throw new IllegalArgumentException("oidc.jwks.refresh.min.interval must not exceed oidc.jwks.cache.max.age");
        }
        if (timeout.toMillis() > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("oidc.jwks.timeout must not exceed " + Integer.MAX_VALUE + " milliseconds");
        }
    }

    public JwksCacheConfiguration withTimeout(Duration timeout) {
        return new JwksCacheConfiguration(maxAge, minRefreshInterval, timeout);
    }

    private static void requirePositive(Duration duration, String key) {
        if (duration == null || duration.isZero() || duration.isNegative()) {
            throw new IllegalArgumentException(key + " must be a positive duration");
        }
    }
}

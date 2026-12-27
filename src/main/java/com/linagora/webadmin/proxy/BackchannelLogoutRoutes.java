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
import java.util.Base64;
import java.util.Map;
import java.util.Optional;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;

import org.apache.james.jwt.MissingOrInvalidKeyException;
import org.apache.james.webadmin.PublicRoutes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import spark.Service;

@Singleton
public class BackchannelLogoutRoutes implements PublicRoutes {

    public static final String PATH = "/backchannel-logout";
    private static final String FORM_CONTENT_TYPE = "application/x-www-form-urlencoded";
    private static final String LOGOUT_TOKEN_PARAM = "logout_token";
    private static final String SID_CLAIM = "sid";
    private static final Logger LOGGER = LoggerFactory.getLogger(BackchannelLogoutRoutes.class);

    private final OidcTokenCache tokenCache;
    private final LogoutTokenVerifier verifier;
    private final ObjectMapper objectMapper;

    @Inject
    public BackchannelLogoutRoutes(OidcTokenCache tokenCache, LogoutTokenVerifier verifier) {
        this.tokenCache = tokenCache;
        this.verifier = verifier;
        if (!verifier.isConfigured()) {
            LOGGER.warn("Logout tokens are accepted without verifying their signature: set 'oidc.jwks.url' and 'oidc.issuer'"
                + " so that only the OIDC provider can log a session out of the cache.");
        }
        this.objectMapper = new ObjectMapper();
    }

    @Override
    public String getBasePath() {
        return PATH;
    }

    @Override
    public void define(Service service) {
        service.post(PATH, (req, res) -> {
            String contentType = req.contentType();
            if (contentType == null || !contentType.startsWith(FORM_CONTENT_TYPE)) {
                res.status(415);
                return "Unsupported Media Type: expected application/x-www-form-urlencoded";
            }

            String logoutToken = req.queryParams(LOGOUT_TOKEN_PARAM);
            if (logoutToken == null || logoutToken.isEmpty()) {
                res.status(400);
                return "Missing logout_token parameter";
            }

            try {
                String sid = extractSid(logoutToken);
                LOGGER.info("Backchannel logout: invalidating session sid={}", sid);
                tokenCache.invalidateBySid(sid).block();
                res.status(200);
                return "";
            } catch (IllegalArgumentException e) {
                LOGGER.warn("Invalid logout token", e);
                res.status(400);
                return "Invalid logout_token: " + e.getMessage();
            } catch (MissingOrInvalidKeyException e) {
                LOGGER.error("Cannot verify a logout token: the keys of the OIDC provider are unavailable", e);
                res.status(503);
                return "Cannot verify logout_token: the keys of the OIDC provider are unavailable";
            }
        });
    }

    private String extractSid(String logoutToken) {
        if (verifier.isConfigured()) {
            return requireSid(verifier.verify(logoutToken));
        }
        return requireSid(decodeUnverified(logoutToken));
    }

    private static String requireSid(Map<String, Object> claims) {
        return Optional.ofNullable(claims.get(SID_CLAIM))
            .map(BackchannelLogoutRoutes::asStringSid)
            .orElseThrow(() -> new IllegalArgumentException("Missing 'sid' claim in logout token"));
    }

    private Map<String, Object> decodeUnverified(String logoutToken) {
        String[] parts = logoutToken.split("\\.");
        if (parts.length < 2) {
            throw new IllegalArgumentException("JWT must have at least 2 parts");
        }
        try {
            byte[] payloadBytes = Base64.getUrlDecoder().decode(addPadding(parts[1]));
            String payloadJson = new String(payloadBytes, StandardCharsets.UTF_8);
            return Optional.ofNullable(objectMapper.readValue(payloadJson, new TypeReference<Map<String, Object>>() {}))
                .orElseThrow(() -> new IllegalArgumentException("The payload is not a JSON object"));
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Unable to decode logout token", e);
        }
    }

    /**
     * The sid is a case-sensitive string (OpenID Connect Front-Channel Logout 1.0 §3, used by
     * Back-Channel Logout 1.0 §2.4): any other JSON type is refused rather than turned into text.
     */
    private static String asStringSid(Object sid) {
        if (sid instanceof String text && !text.isEmpty()) {
            return text;
        }
        throw new IllegalArgumentException("'sid' claim in logout token must be a non-empty string");
    }

    private static String addPadding(String base64url) {
        int pad = base64url.length() % 4;
        if (pad == 2) {
            return base64url + "==";
        }
        if (pad == 3) {
            return base64url + "=";
        }
        return base64url;
    }

}

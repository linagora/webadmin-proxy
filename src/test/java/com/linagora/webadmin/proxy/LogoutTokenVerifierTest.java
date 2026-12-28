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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockserver.model.HttpRequest.request;
import static org.mockserver.model.HttpResponse.response;

import java.net.URI;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.IntStream;

import org.apache.james.jwt.MissingOrInvalidKeyException;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockserver.integration.ClientAndServer;
import org.mockserver.model.ClearType;
import org.mockserver.model.Delay;
import org.mockserver.verify.VerificationTimes;

import com.fasterxml.jackson.databind.ObjectMapper;

import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.RsaPublicJwk;

class LogoutTokenVerifierTest {

    static final KeyPair KEYS = Jwts.SIG.RS256.keyPair().build();
    static final KeyPair OTHER_KEYS = Jwts.SIG.RS256.keyPair().build();
    static final String ISSUER = "https://sso.example.com";
    static final String CLIENT_ID = "my-client";
    static final String SID = "session-1";
    static final String KEY_ID = "key-1";

    private static ClientAndServer provider;

    private LogoutTokenVerifier testee;

    @BeforeAll
    static void startProvider() throws Exception {
        provider = ClientAndServer.startClientAndServer(0);
        provider.when(request().withPath("/jwks")).respond(response().withBody(jwks()));
    }

    @AfterAll
    static void stopProvider() {
        provider.stop();
    }

    static String jwks() throws Exception {
        RsaPublicJwk jwk = Jwks.builder().key((java.security.interfaces.RSAPublicKey) KEYS.getPublic()).id(KEY_ID).build();
        return new ObjectMapper().writeValueAsString(Map.of("keys", List.of(Map.copyOf(jwk))));
    }

    /** A logout token as OpenID Connect Back-Channel Logout 1.0 section 2.4 describes it. */
    static JwtBuilder logoutToken() {
        return Jwts.builder()
            .header().keyId(KEY_ID).and()
            .issuer(ISSUER)
            .audience().add(CLIENT_ID).and()
            .issuedAt(new Date())
            .claim("sid", SID)
            .claim("events", Map.of("http://schemas.openid.net/event/backchannel-logout", Map.of()));
    }

    static WebAdminProxyConfiguration configuration(int providerPort) throws Exception {
        return WebAdminProxyConfiguration.builder()
            .oidcConfiguration(new OidcConfiguration(null, null, List.of("webadmin"), "email", Duration.ofMinutes(1),
                Optional.of(new BackchannelLogoutConfiguration(
                    URI.create("http://localhost:" + providerPort + "/jwks").toURL(), ISSUER))))
            .addClient(CLIENT_ID, ClientConfiguration.builder().webadminBackend("http://localhost").webadminToken("t").build())
            .build();
    }

    @BeforeEach
    void setUp() throws Exception {
        provider.clear(request().withPath("/jwks"), ClearType.LOG);
        testee = new LogoutTokenVerifier(configuration(provider.getLocalPort()));
    }

    private static String signed(JwtBuilder token) {
        return token.signWith(KEYS.getPrivate()).compact();
    }

    private void assertRefused(String token) {
        assertThatThrownBy(() -> testee.verify(token)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void shouldAcceptALogoutTokenOfTheProvider() {
        assertThat(testee.verify(signed(logoutToken())).get("sid")).isEqualTo(SID);
    }

    @Test
    void shouldAcceptAConfiguredAudience() {
        assertThat(testee.verify(signed(logoutToken().audience().clear().add("webadmin").and())).get("sid")).isEqualTo(SID);
    }

    @Test
    void shouldAcceptATokenWithoutKeyIdWhenTheProviderHasASingleKey() {
        assertThat(testee.verify(signed(logoutToken().header().empty().and())).get("sid")).isEqualTo(SID);
    }

    @Test
    void shouldRefuseAnUnsignedToken() {
        assertRefused(logoutToken().compact());
    }

    @Test
    void shouldRefuseATokenSignedByAnotherKey() {
        assertRefused(logoutToken().signWith(OTHER_KEYS.getPrivate()).compact());
    }

    @Test
    void shouldRefuseAnUnknownKeyId() {
        assertRefused(signed(logoutToken().header().keyId("other").and()));
    }

    @Test
    void shouldRefuseATokenSignedWithASharedSecret() {
        assertRefused(logoutToken().signWith(Jwts.SIG.HS256.key().build()).compact());
    }

    @Test
    void shouldRefuseAnotherIssuer() {
        assertRefused(signed(logoutToken().issuer("https://evil.example.com")));
    }

    @Test
    void shouldRefuseAnotherAudience() {
        assertRefused(signed(logoutToken().audience().clear().add("other-client").and()));
    }

    @Test
    void shouldRefuseAnExpiredToken() {
        assertRefused(signed(logoutToken().expiration(Date.from(Instant.now().minus(Duration.ofMinutes(5))))));
    }

    @Test
    void shouldRefuseAnOldToken() {
        assertRefused(signed(logoutToken().issuedAt(Date.from(Instant.now().minus(Duration.ofHours(1))))));
    }

    @Test
    void shouldRefuseATokenWithoutIssueDate() {
        assertRefused(signed(logoutToken().issuedAt(null)));
    }

    /** An ID token is signed by the same key, for the same audience: it must not log anyone out. */
    @Test
    void shouldRefuseATokenThatIsNotALogoutToken() {
        assertRefused(signed(logoutToken().claim("events", null)));
        assertRefused(signed(logoutToken().claim("events", Map.of("other", Map.of()))));
        assertRefused(signed(logoutToken().claim("nonce", "n-1")));
    }

    @Test
    void shouldRefuseWhatIsNotAJwt() {
        assertRefused("not-a-jwt");
        assertRefused("a.b.c");
    }

    @Test
    void theUnavailableKeysOfAProviderShouldNotBlockTheLogoutsOfAnother() throws Exception {
        ClientAndServer broken = ClientAndServer.startClientAndServer(0);
        try {
            OidcConfiguration down = configuration(broken.getLocalPort()).oidcConfiguration();
            OidcConfiguration up = configuration(provider.getLocalPort()).oidcConfiguration();
            String token = signed(logoutToken().audience().clear().add("webadmin").and());

            // Whatever the order of the providers
            assertThat(new LogoutTokenVerifier(WebAdminProxyConfiguration.builder()
                .oidcProvider("a", down).oidcProvider("b", up).build()).verify(token).get("sid")).isEqualTo(SID);
            assertThat(new LogoutTokenVerifier(WebAdminProxyConfiguration.builder()
                .oidcProvider("a", up).oidcProvider("b", down).build()).verify(token).get("sid")).isEqualTo(SID);
        } finally {
            broken.stop();
        }
    }

    @Test
    void shouldTellUnavailableKeysFromAnInvalidToken() throws Exception {
        ClientAndServer broken = ClientAndServer.startClientAndServer(0);
        try {
            LogoutTokenVerifier verifier = new LogoutTokenVerifier(configuration(broken.getLocalPort()));
            assertThatThrownBy(() -> verifier.verify(signed(logoutToken()))).isInstanceOf(MissingOrInvalidKeyException.class);
        } finally {
            broken.stop();
        }
    }

    @Test
    void shouldFetchTheKeysOnceForSeveralTokens() {
        IntStream.range(0, 5).forEach(i -> testee.verify(signed(logoutToken())));

        provider.verify(request().withPath("/jwks"), VerificationTimes.once());
    }

    @Test
    void unknownKeyIdsShouldNotFetchTheKeysAtEachRequest() {
        testee.verify(signed(logoutToken()));
        IntStream.range(0, 5).forEach(i -> assertRefused(signed(logoutToken().header().keyId("forged-" + i).and())));

        provider.verify(request().withPath("/jwks"), VerificationTimes.atMost(2));
    }

    @Test
    void aTokenOfAnotherIssuerShouldNotFetchTheKeys() {
        assertRefused(signed(logoutToken().issuer("https://evil.example.com")));
        assertRefused("not-a-jwt");
        assertRefused("a.b.c");

        provider.verify(request().withPath("/jwks"), VerificationTimes.never());
    }

    @Test
    void aSlowKeyEndpointShouldFailWithinTheTimeout() throws Exception {
        ClientAndServer slow = ClientAndServer.startClientAndServer(0);
        try {
            slow.when(request().withPath("/jwks")).respond(response().withBody(jwks()).withDelay(Delay.seconds(30)));
            CachedJwksKeys keys = new CachedJwksKeys(URI.create("http://localhost:" + slow.getLocalPort() + "/jwks").toURL(),
                JwksCacheConfiguration.DEFAULT.withTimeout(Duration.ofMillis(500)), Clock.systemUTC());

            long start = System.nanoTime();
            assertThatThrownBy(() -> keys.get(KEY_ID)).isInstanceOf(MissingOrInvalidKeyException.class);
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(5));
        } finally {
            slow.stop();
        }
    }

    @Test
    void anUnavailableKeyEndpointShouldNotBeAskedAtEachRequest() throws Exception {
        ClientAndServer broken = ClientAndServer.startClientAndServer(0);
        try {
            LogoutTokenVerifier verifier = new LogoutTokenVerifier(configuration(broken.getLocalPort()));
            IntStream.range(0, 5).forEach(i -> assertThatThrownBy(() -> verifier.verify(signed(logoutToken())))
                .isInstanceOf(MissingOrInvalidKeyException.class));

            broken.verify(request().withPath("/jwks"), VerificationTimes.once());
        } finally {
            broken.stop();
        }
    }
}

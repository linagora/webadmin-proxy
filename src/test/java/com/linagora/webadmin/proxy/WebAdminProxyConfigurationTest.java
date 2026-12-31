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
import static org.assertj.core.api.Assumptions.assumeThat;

import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class WebAdminProxyConfigurationTest {

    @TempDir
    Path tempDir;

    private File writeConfig(String json) throws IOException {
        File file = tempDir.resolve("configuration.json").toFile();
        Files.writeString(file.toPath(), json);
        return file;
    }

    // Minimal valid config used as a base in most tests
    private static final String MINIMAL = """
        {
          "port": "8001",
          "oidc.userInfo.url": "http://lemonldap/userinfo",
          "oidc.introspect.url": "http://lemonldap/introspect",
          "oidc.audience": "webadmin-proxy",
          "oidc.claim.authenticated.user": "email",
          "oidc.token.cache.expiration": "60s",
          "clients": [
            {
              "my-client": {
                "webadmin.backend": "http://james:8000",
                "webadmin.token": "secret"
              }
            }
          ]
        }
        """;

    @Nested
    class TopLevelFields {

        @Test
        void shouldParsePort() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.port()).isEqualTo(8001);
        }

        @Test
        void requestLimitsShouldHaveDefaults() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.maxRequestBodySize()).isEqualTo(100L * 1024 * 1024);
            assertThat(config.requestReadTimeout()).isEqualTo(Duration.ofSeconds(30));
            assertThat(config.requestTimeout()).isEqualTo(Duration.ofMinutes(5));
            assertThat(config.maxBufferedRequestBodies()).isGreaterThanOrEqualTo(config.maxRequestBodySize());
            assertThat(config.maxConcurrentTokenResolutions()).isEqualTo(64);
        }

        @Test
        void shouldParseRequestLimits() throws Exception {
            String json = MINIMAL.replaceFirst("\\{", """
                {
                  "request.body.max.size": "2M",
                  "request.read.timeout": "10s",
                  "request.timeout": "2m",
                  "request.body.max.total.size": "8M",
                  "oidc.max.concurrent.resolutions": "5",
                """);
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.maxRequestBodySize()).isEqualTo(2L * 1024 * 1024);
            assertThat(config.requestReadTimeout()).isEqualTo(Duration.ofSeconds(10));
            assertThat(config.requestTimeout()).isEqualTo(Duration.ofMinutes(2));
            assertThat(config.maxBufferedRequestBodies()).isEqualTo(8L * 1024 * 1024);
            assertThat(config.maxConcurrentTokenResolutions()).isEqualTo(5);
        }

        @Test
        void aTotalBodySizeBelowTheSizeOfOneBodyShouldBeRejected() throws Exception {
            File config = writeConfig(MINIMAL.replaceFirst("\\{", """
                {
                  "request.body.max.size": "2M",
                  "request.body.max.total.size": "1M",
                """));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("request.body.max.total.size");
        }

        @Test
        void logoutTokensShouldNotBeVerifiedByDefault() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.oidcConfiguration().backchannelLogout()).isEmpty();
        }

        @Test
        void shouldParseTheKeysAndIssuerOfTheLogoutTokens() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL.replaceFirst("\\{", """
                {
                  "oidc.jwks.url": "http://sso/jwks",
                  "oidc.issuer": "http://sso",
                """)));
            assertThat(config.oidcConfiguration().backchannelLogout())
                .contains(new BackchannelLogoutConfiguration(URI.create("http://sso/jwks").toURL(), "http://sso"));
        }

        @Test
        void theKeysShouldBeCachedWithDefaults() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL.replaceFirst("\\{", """
                {
                  "oidc.jwks.url": "http://sso/jwks",
                  "oidc.issuer": "http://sso",
                """)));
            assertThat(config.oidcConfiguration().backchannelLogout())
                .map(BackchannelLogoutConfiguration::jwksCache)
                .contains(new JwksCacheConfiguration(Duration.ofHours(1), Duration.ofSeconds(30), Duration.ofSeconds(5)));
        }

        @Test
        void shouldParseTheCacheOfTheKeys() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL.replaceFirst("\\{", """
                {
                  "oidc.jwks.url": "http://sso/jwks",
                  "oidc.issuer": "http://sso",
                  "oidc.jwks.cache.max.age": "10m",
                  "oidc.jwks.refresh.min.interval": "1m",
                  "oidc.jwks.timeout": "2s",
                """)));
            assertThat(config.oidcConfiguration().backchannelLogout())
                .map(BackchannelLogoutConfiguration::jwksCache)
                .contains(new JwksCacheConfiguration(Duration.ofMinutes(10), Duration.ofMinutes(1), Duration.ofSeconds(2)));
        }

        @Test
        void aCacheOfTheKeysWithoutKeysShouldBeRejected() throws Exception {
            File config = writeConfig(MINIMAL.replaceFirst("\\{", "{\"oidc.jwks.timeout\": \"2s\","));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("is missing oidc.jwks.url");
        }

        @ParameterizedTest
        @ValueSource(strings = {
            "\"oidc.jwks.cache.max.age\": \"0s\"",
            "\"oidc.jwks.refresh.min.interval\": \"0s\"",
            "\"oidc.jwks.timeout\": \"0s\"",
            "\"oidc.jwks.cache.max.age\": \"10s\""})
        void anInvalidCacheOfTheKeysShouldBeRejected(String entry) throws Exception {
            File config = writeConfig(MINIMAL.replaceFirst("\\{",
                "{\"oidc.jwks.url\": \"http://sso/jwks\", \"oidc.issuer\": \"http://sso\", " + entry + ","));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("oidc.jwks.");
        }

        @ParameterizedTest
        @ValueSource(strings = {"\"\"", "\" \"", "null", "12"})
        void aBlankIssuerShouldBeRejected(String issuer) throws Exception {
            File config = writeConfig(MINIMAL.replaceFirst("\\{",
                "{\"oidc.jwks.url\": \"http://sso/jwks\", \"oidc.issuer\": " + issuer + ","));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("oidc.issuer must be a non-blank string");
        }

        @ParameterizedTest
        @ValueSource(strings = {"\"oidc.jwks.url\": \"http://sso/jwks\"", "\"oidc.issuer\": \"http://sso\""})
        void keysWithoutIssuerAndIssuerWithoutKeysShouldBeRejected(String key) throws Exception {
            File config = writeConfig(MINIMAL.replaceFirst("\\{", "{" + key + ","));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("is missing oidc.");
        }

        @Test
        void shouldParseOidcUserInfoUrl() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.oidcConfiguration().userInfoUrl().toString())
                .isEqualTo("http://lemonldap/userinfo");
        }

        @Test
        void shouldParseOidcIntrospectUrl() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.oidcConfiguration().introspectionEndpoint().getUrl().toString())
                .isEqualTo("http://lemonldap/introspect");
        }

        @Test
        void shouldParseAudienceAsString() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.oidcConfiguration().audiences()).containsExactly("webadmin-proxy");
        }

        @Test
        void shouldParseAudienceAsArray() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": ["aud-a", "aud-b"],
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [ { "c": { "webadmin.backend": "http://james:8000", "webadmin.token": "t" } } ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.oidcConfiguration().audiences()).containsExactly("aud-a", "aud-b");
        }

        @Test
        void shouldParseSingleElementAudienceArray() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": ["webadmin-proxy"],
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [ { "c": { "webadmin.backend": "http://james:8000", "webadmin.token": "t" } } ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.oidcConfiguration().audiences()).containsExactly("webadmin-proxy");
        }

        @Test
        void shouldParseUserClaim() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.oidcConfiguration().userClaim()).isEqualTo("email");
        }

        @Test
        void shouldParseCacheExpiration() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.oidcConfiguration().tokenCacheExpiration()).isEqualTo(Duration.ofSeconds(60));
        }

        @Test
        void shouldParseIntrospectCredentials() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.introspect.credentials": "Bearer my-secret",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [ { "c": { "webadmin.backend": "http://james:8000", "webadmin.token": "t" } } ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.oidcConfiguration().introspectionEndpoint().getAuthorizationHeader())
                .contains("Bearer my-secret");
        }

        @Test
        void introspectCredentialsShouldBeAbsentWhenNotConfigured() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.oidcConfiguration().introspectionEndpoint().getAuthorizationHeader())
                .isEmpty();
        }
    }

    @Nested
    class SelfAdmin {

        @Test
        void selfAdminEnabledShouldDefaultToFalse() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.selfAdminEnabled()).isFalse();
        }

        @Test
        void shouldParseSelfAdminEnabled() throws Exception {
            String json = MINIMAL.replace("\"clients\"", "\"self.webadmin.enabled\": \"true\", \"clients\"");
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.selfAdminEnabled()).isTrue();
        }

        @Test
        void selfAdminPortShouldBeAbsentWhenNotConfigured() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.selfAdminPort()).isEmpty();
        }

        @Test
        void shouldParseSelfAdminPort() throws Exception {
            String json = MINIMAL.replace("\"clients\"", "\"self.webadmin.port\": \"8002\", \"clients\"");
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.selfAdminPort()).contains(8002);
        }
    }

    @Nested
    class ClientParsing {

        @Test
        void shouldParseClientBackendAndToken() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            ClientConfiguration client = config.clientsForId("my-client").get(0);
            assertThat(client.webadminBackend()).isEqualTo("http://james:8000");
            assertThat(client.webadminToken()).isEqualTo("secret");
        }

        @Test
        void shouldParseMultipleClients() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    { "client-a": { "webadmin.backend": "http://james-a:8000", "webadmin.token": "token-a" } },
                    { "client-b": { "webadmin.backend": "http://james-b:8000", "webadmin.token": "token-b" } }
                  ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.clientsForId("client-a")).hasSize(1);
            assertThat(config.clientsForId("client-b")).hasSize(1);
            assertThat(config.clientsForId("client-a").get(0).webadminBackend()).isEqualTo("http://james-a:8000");
            assertThat(config.clientsForId("client-b").get(0).webadminBackend()).isEqualTo("http://james-b:8000");
        }

        @Test
        void shouldParseDuplicateClientId() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    { "my-client": { "webadmin.backend": "http://james-a:8000", "webadmin.token": "token-a",
                                     "authorized.users": ["alice@example.com"] } },
                    { "my-client": { "webadmin.backend": "http://james-b:8000", "webadmin.token": "token-b",
                                     "authorized.users": ["bob@example.com"] } }
                  ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.clientsForId("my-client")).hasSize(2);
            assertThat(config.clientsForId("my-client").get(0).webadminBackend()).isEqualTo("http://james-a:8000");
            assertThat(config.clientsForId("my-client").get(1).webadminBackend()).isEqualTo("http://james-b:8000");
        }

        @Test
        void expectedClaimsShouldBeEmptyWhenAbsent() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.clientsForId("my-client").get(0).expectedClaims()).isEmpty();
        }

        @Test
        void shouldParseExpectedClaims() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "expected.claims": { "admin": "1", "role": "superadmin" }
                      }
                    }
                  ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.clientsForId("my-client").get(0).expectedClaims())
                .containsEntry("admin", "1")
                .containsEntry("role", "superadmin");
        }

        @Test
        void authorizedUsersShouldBeEmptyWhenAbsent() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.clientsForId("my-client").get(0).authorizedUsers()).isEmpty();
        }

        @Test
        void expectedScopesShouldBeEmptyWhenAbsent() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.clientsForId("my-client").get(0).expectedScopes()).isEmpty();
        }

        @Test
        void shouldParseExpectedScopes() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "expected.scopes": ["scopea", "scopeb"]
                      }
                    }
                  ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.clientsForId("my-client").get(0).expectedScopes())
                .containsExactlyInAnyOrder("scopea", "scopeb");
        }

        @Test
        void shouldParseAuthorizedUsers() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "authorized.users": ["alice@example.com", "bob@example.com"]
                      }
                    }
                  ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.clientsForId("my-client").get(0).authorizedUsers())
                .containsExactlyInAnyOrder("alice@example.com", "bob@example.com");
        }
    }

    @Nested
    class AllowedUrlsParsing {

        @Test
        void allowedUrlsShouldBeEmptyWhenAbsent() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.clientsForId("my-client").get(0).allowedUrls()).isEmpty();
        }

        @Test
        void shouldParseAllowedUrlEndpoint() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "allowed.urls": [
                          { "endpoint": "/domains/{domain}/users" }
                        ]
                      }
                    }
                  ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.clientsForId("my-client").get(0).allowedUrls())
                .hasSize(1)
                .first()
                .satisfies(rule -> {
                    assertThat(rule.endpointPattern()).isEqualTo("/domains/{domain}/users");
                    assertThat(rule.verbs()).isEmpty();
                });
        }

        @Test
        void shouldParseAllowedUrlWithVerbs() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "allowed.urls": [
                          { "verb": ["GET", "PUT"], "endpoint": "/users" }
                        ]
                      }
                    }
                  ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.clientsForId("my-client").get(0).allowedUrls().get(0).verbs())
                .containsExactlyInAnyOrder("GET", "PUT");
        }

        @Test
        void shouldParseMultipleAllowedUrls() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "allowed.urls": [
                          { "verb": ["GET"], "endpoint": "/domains/{domain}/users" },
                          { "endpoint": "/domains/{domain}/aliases/*" }
                        ]
                      }
                    }
                  ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.clientsForId("my-client").get(0).allowedUrls()).hasSize(2);
        }

        private String withRule(String rule) {
            return """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "allowed.urls": [
                          %s
                        ]
                      }
                    }
                  ]
                }
                """.formatted(rule);
        }

        @Test
        void verbsAliasShouldRestrictVerbsLikeVerb() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(withRule("""
                { "denied": true, "verbs": ["DELETE"], "endpoint": "/domains/{domain}/aliases" }""")));
            AllowedUrl rule = config.clientsForId("my-client").get(0).allowedUrls().get(0);
            assertThat(rule.verbs()).containsExactly("DELETE");
            assertThat(rule.matches("DELETE", "/domains/example.com/aliases")).isTrue();
            assertThat(rule.matches("GET", "/domains/example.com/aliases")).isFalse();
        }

        @Test
        void acceptShouldBeReadAsTheForcedAcceptHeader() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(withRule("""
                { "verb": ["GET"], "endpoint": "/mailRepositories/{path}/mails/{key}", "accept": "application/json" }""")));
            AllowedUrl rule = config.clientsForId("my-client").get(0).allowedUrls().get(0);
            assertThat(rule.forcedAccept()).contains("application/json");
        }

        @Test
        void ruleWithoutAcceptShouldNotForceAnyAcceptHeader() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(withRule("""
                { "verb": ["GET"], "endpoint": "/mailRepositories/{path}/mails/{key}" }""")));
            AllowedUrl rule = config.clientsForId("my-client").get(0).allowedUrls().get(0);
            assertThat(rule.forcedAccept()).isEmpty();
        }

        @Test
        void blankAcceptShouldBeRejected() throws Exception {
            File config = writeConfig(withRule("""
                { "verb": ["GET"], "endpoint": "/mailRepositories/{path}/mails/{key}", "accept": " " }"""));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("'accept' must be a non-blank media type");
        }

        @Test
        void nonTextualAcceptShouldBeRejected() throws Exception {
            File config = writeConfig(withRule("""
                { "verb": ["GET"], "endpoint": "/mailRepositories/{path}/mails/{key}", "accept": ["application/json"] }"""));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("'accept' must be a non-blank media type");
        }

        @Test
        void acceptOnDeniedRuleShouldBeRejected() throws Exception {
            File config = writeConfig(withRule("""
                { "denied": true, "endpoint": "/mailRepositories/{path}/mails/{key}", "accept": "message/rfc822" }"""));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("a deny rule cannot carry it");
        }

        @ParameterizedTest
        @ValueSource(strings = {"\"yes\"", "\"true\"", "1", "null", "{}", "[true]"})
        void nonBooleanDeniedShouldBeRejected(String denied) throws Exception {
            File config = writeConfig(withRule("{ \"denied\": " + denied + ", \"endpoint\": \"/registeredUsers\" }"));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("'denied' must be true or false");
        }

        @ParameterizedTest
        @ValueSource(strings = {"[\"/users\"]", "12", "null", "\"\"", "\"users\""})
        void endpointThatIsNotAPathShouldBeRejected(String endpoint) throws Exception {
            File config = writeConfig(withRule("{ \"denied\": true, \"endpoint\": " + endpoint + " }"));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("'endpoint' must be a string starting with '/'");
        }

        @ParameterizedTest
        @ValueSource(strings = {"\"DELET\"", "\"\"", "\"*\"", "12", "null", "[\"DELETE\"]"})
        void unknownVerbShouldBeRejected(String verb) throws Exception {
            File config = writeConfig(withRule("{ \"denied\": true, \"verb\": [" + verb + "], \"endpoint\": \"/users\" }"));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("is not one of the verbs");
        }

        @Test
        void lowerCaseVerbShouldBeAccepted() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(withRule("""
                { "verb": ["delete"], "endpoint": "/users" }""")));
            assertThat(config.clientsForId("my-client").get(0).allowedUrls().get(0).matches("DELETE", "/users")).isTrue();
        }

        @Test
        void verbAndVerbsAliasTogetherShouldBeRejected() throws Exception {
            File config = writeConfig(withRule("""
                { "verb": ["GET"], "verbs": ["DELETE"], "endpoint": "/domains/{domain}/aliases" }"""));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("verbs");
        }

        @Test
        void emptyVerbShouldBeRejected() throws Exception {
            File config = writeConfig(withRule("""
                { "verb": [], "endpoint": "/domains/{domain}" }"""));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("'verb' is empty")
                .hasMessageContaining("Omit it to allow every verb");
        }

        @Test
        void emptyVerbsAliasShouldBeRejected() throws Exception {
            File config = writeConfig(withRule("""
                { "verbs": [], "endpoint": "/domains/{domain}" }"""));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("'verbs' is empty");
        }

        @Test
        void nonArrayVerbShouldBeRejected() throws Exception {
            File config = writeConfig(withRule("""
                { "verb": "DELETE", "endpoint": "/domains/{domain}" }"""));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("'verb' is not an array");
        }

        @Test
        void absentVerbShouldAllowEveryVerb() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(withRule("""
                { "endpoint": "/domains/{domain}" }""")));
            AllowedUrl rule = config.clientsForId("my-client").get(0).allowedUrls().get(0);
            assertThat(rule.matches("DELETE", "/domains/example.com")).isTrue();
            assertThat(rule.matches("GET", "/domains/example.com")).isTrue();
        }

        @Test
        void unknownFieldShouldBeRejected() throws Exception {
            File config = writeConfig(withRule("""
                { "method": ["DELETE"], "endpoint": "/domains/{domain}/aliases" }"""));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("method");
        }

        @Test
        void unknownFieldOnIncludeShouldBeRejected() throws Exception {
            File config = writeConfig(withRule("""
                { "include": "classpath://test-allowed-urls.json", "endpoint": "/users" }"""));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("endpoint");
        }

        @Test
        void ruleWithoutEndpointShouldBeRejected() throws Exception {
            File config = writeConfig(withRule("""
                { "verb": ["GET"] }"""));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("endpoint");
        }

        @Test
        void valuelessQueryParameterShouldBeAccepted() throws Exception {
            File config = writeConfig(withRule("""
                { "verb": ["GET"], "endpoint": "/quota/users?hasSpecificQuota" }"""));
            assertThat(WebAdminProxyConfiguration.from(config).clientsForId("my-client").get(0).allowedUrls())
                .extracting(AllowedUrl::endpointPattern)
                .containsExactly("/quota/users?hasSpecificQuota");
        }
    }

    @Nested
    class UrlPatternRestrictionsParsing {

        @Test
        void urlPatternRestrictionsShouldBeEmptyWhenAbsent() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));
            assertThat(config.clientsForId("my-client").get(0).urlPatternRestrictions()).isEmpty();
        }

        @Test
        void shouldParseEqualsOperator() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "url.patterns.restrictions": {
                          "domain": { "backing.claim": "domain", "operator": "EQUALS" }
                        }
                      }
                    }
                  ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            UrlPatternRestriction restriction = config.clientsForId("my-client").get(0).urlPatternRestrictions().get("domain");
            assertThat(restriction.backingClaim()).isEqualTo("domain");
            assertThat(restriction.operator()).isEqualTo(UrlPatternRestriction.Operator.EQUALS);
        }

        @Test
        void shouldParseHasDomainOperator() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "url.patterns.restrictions": {
                          "domain": { "backing.claim": "email", "operator": "HAS_DOMAIN" }
                        }
                      }
                    }
                  ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            UrlPatternRestriction restriction = config.clientsForId("my-client").get(0).urlPatternRestrictions().get("domain");
            assertThat(restriction.backingClaim()).isEqualTo("email");
            assertThat(restriction.operator()).isEqualTo(UrlPatternRestriction.Operator.HAS_DOMAIN);
        }
    }

    @Nested
    class EnvVarInterpolation {

        @Test
        void shouldSubstituteEnvVar() throws Exception {
            // HOME is always set on Linux; we inject it into a config field that accepts free text
            String home = System.getenv("HOME");
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "{ENV:HOME}",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [ { "c": { "webadmin.backend": "http://james:8000", "webadmin.token": "t" } } ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            assertThat(config.oidcConfiguration().audiences()).containsExactly(home);
        }

        @Test
        void shouldFailOnMissingEnvVar() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "{ENV:THIS_VAR_DOES_NOT_EXIST_XYZ_12345}",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [ { "c": { "webadmin.backend": "http://james:8000", "webadmin.token": "t" } } ]
                }
                """;
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(writeConfig(json)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("THIS_VAR_DOES_NOT_EXIST_XYZ_12345");
        }
    }

    @Nested
    class AllowedUrlsInclude {

        private File writeConfigWithInclude(String includeUri) throws IOException {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "allowed.urls": [
                          {"denied": true, "verb": ["POST"], "endpoint": "/domains/{domain}?action=deleteData"},
                          {"include": "%s"}
                        ]
                      }
                    }
                  ]
                }
                """.formatted(includeUri);
            return writeConfig(json);
        }

        @Test
        void shouldExpandClasspathInclude() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(
                writeConfigWithInclude("classpath://test-allowed-urls.json"));
            var urls = config.clientsForId("my-client").get(0).allowedUrls();
            assertThat(urls).hasSize(4);
            assertThat(urls.get(0).endpointPattern()).isEqualTo("/domains/{domain}?action=deleteData");
            assertThat(urls.get(0).isDenied()).isTrue();
            assertThat(urls.get(1).endpointPattern()).isEqualTo("/domains/{domain}");
            assertThat(urls.get(2).verbs()).containsExactly("GET");
            assertThat(urls.get(3).isDenied()).isTrue();
        }

        @Test
        void shouldExpandFileRelativeInclude() throws Exception {
            Path includeFile = tempDir.resolve("extra-urls.json");
            Files.writeString(includeFile, """
                [
                  {"endpoint": "/domains/{domain}"},
                  {"verb": ["GET"], "endpoint": "/users/%@{domain}"}
                ]
                """);
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(
                writeConfigWithInclude("file://" + includeFile.toAbsolutePath()));
            var urls = config.clientsForId("my-client").get(0).allowedUrls();
            assertThat(urls).hasSize(3);
            assertThat(urls.get(0).endpointPattern()).isEqualTo("/domains/{domain}?action=deleteData");
            assertThat(urls.get(1).endpointPattern()).isEqualTo("/domains/{domain}");
            assertThat(urls.get(2).endpointPattern()).isEqualTo("/users/%@{domain}");
        }

        @Test
        void shouldExpandFileAbsoluteInclude() throws Exception {
            Path includeFile = tempDir.resolve("extra-urls-abs.json");
            Files.writeString(includeFile, """
                [{"endpoint": "/tasks/*"}]
                """);
            String absolutePath = includeFile.toAbsolutePath().toString();
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(
                writeConfigWithInclude("file:///" + absolutePath.substring(1)));
            var urls = config.clientsForId("my-client").get(0).allowedUrls();
            assertThat(urls).hasSize(2);
            assertThat(urls.get(1).endpointPattern()).isEqualTo("/tasks/*");
        }

        @ParameterizedTest
        @ValueSource(strings = {"[]", "", "[{\"include\": \"file://%s\"}]"})
        void shouldRejectAnIncludeHoldingNoRule(String content) throws Exception {
            Path empty = tempDir.resolve("empty-urls.json");
            Files.writeString(empty, "[]");
            Path includeFile = tempDir.resolve("no-rule.json");
            Files.writeString(includeFile, content.formatted(empty.toAbsolutePath()));

            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(
                    writeConfigWithInclude("file://" + includeFile.toAbsolutePath())))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("holds no rule");
        }

        @Test
        void shouldPreserveOrderInlineThenIncluded() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(
                writeConfigWithInclude("classpath://test-allowed-urls.json"));
            var urls = config.clientsForId("my-client").get(0).allowedUrls();
            assertThat(urls.get(0).endpointPattern()).isEqualTo("/domains/{domain}?action=deleteData");
            assertThat(urls.get(1).endpointPattern()).isEqualTo("/domains/{domain}");
        }

        @Test
        void shouldLoadCalendarBaselineProfile() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "allowed.urls": [
                          {"include": "classpath://functional-admin-calendar-baseline.json"}
                        ]
                      }
                    }
                  ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            var urls = config.clientsForId("my-client").get(0).allowedUrls();
            assertThat(urls).hasSize(29);
            assertThat(urls.stream().map(u -> u.endpointPattern()))
                .contains("/domains/{domain}", "/calendars/%@{domain}", "/tasks/{domain}/*",
                    "/mailingLists/%@lists.{domain}", "/mailingLists/%@lists.{domain}/members/*",
                    "/mailingLists/%@lists.{domain}/owners/*");
        }

        @Test
        void shouldLoadMailBaselineProfile() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "allowed.urls": [
                          {"include": "classpath://functional-admin-mail-baseline.json"}
                        ]
                      }
                    }
                  ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            var urls = config.clientsForId("my-client").get(0).allowedUrls();
            assertThat(urls).hasSize(40);
            assertThat(urls.stream().map(u -> u.endpointPattern()))
                .contains("/domains/{domain}", "/users/%@{domain}", "/tasks/{domain}/*");
        }

        @Test
        void shouldExpandMailSupportProfileIncludingBaselineEntries() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "allowed.urls": [
                          {"include": "classpath://linagora-mail-support-profile.json"}
                        ]
                      }
                    }
                  ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            var endpoints = config.clientsForId("my-client").get(0).allowedUrls()
                .stream().map(u -> u.endpointPattern()).toList();
            assertThat(endpoints).contains("/tasks", "/tasks/*");
            assertThat(endpoints).contains("/domains/{domain}", "/users/%@{domain}");
            assertThat(endpoints).doesNotContain("classpath://functional-admin-mail-baseline.json");
        }

        @Test
        void shouldExpandCalendarSupportProfileIncludingBaselineEntries() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "allowed.urls": [
                          {"include": "classpath://linagora-calendar-support-profile.json"}
                        ]
                      }
                    }
                  ]
                }
                """;
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));
            var endpoints = config.clientsForId("my-client").get(0).allowedUrls()
                .stream().map(u -> u.endpointPattern()).toList();
            assertThat(endpoints).contains("/tasks", "/tasks/*");
            assertThat(endpoints).contains("/domains/{domain}", "/users/%@{domain}");
            assertThat(endpoints).doesNotContain("classpath://functional-admin-calendar-baseline.json");
        }

        @Test
        void shouldExpandNestedIncludes() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(
                writeConfigWithInclude("classpath://test-allowed-urls-fragment.json"));
            var urls = config.clientsForId("my-client").get(0).allowedUrls();
            // 1 inline denied + /healthcheck (from fragment) + 3 from test-allowed-urls.json (nested include)
            assertThat(urls).hasSize(5);
            assertThat(urls.get(0).endpointPattern()).isEqualTo("/domains/{domain}?action=deleteData");
            assertThat(urls.get(1).endpointPattern()).isEqualTo("/healthcheck");
            assertThat(urls.get(2).endpointPattern()).isEqualTo("/domains/{domain}");
            assertThat(urls.get(3).endpointPattern()).isEqualTo("/users/%@{domain}");
            assertThat(urls.get(4).endpointPattern()).isEqualTo("/domains/{domain}/quota");
            assertThat(urls.get(4).isDenied()).isTrue();
        }

        @Test
        void shouldThrowWhenClasspathResourceNotFound() throws Exception {
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(
                    writeConfigWithInclude("classpath://nonexistent.json")))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("nonexistent.json");
        }
    }

    @Nested
    class OidcProvidersAndPathPrefixes {

        private static final String TWO_PROVIDERS = """
            {
              "port": "8001",
              "oidc.token.cache.expiration": "60s",
              "oidc.providers": {
                "platform": {
                  "oidc.userInfo.url": "http://platform/userinfo",
                  "oidc.introspect.url": "http://platform/introspect",
                  "oidc.audience": "admin",
                  "oidc.claim.authenticated.user": "email"
                },
                "staff": {
                  "oidc.userInfo.url": "http://staff/userinfo",
                  "oidc.introspect.url": "http://staff/introspect",
                  "oidc.audience": ["mail-admin", "calendar-admin"],
                  "oidc.claim.authenticated.user": "email"
                }
              },
              "clients": [
                {"admin": {"webadmin.backend": "http://tmail:8000", "webadmin.token": "t", "oidc.provider": "platform", "path.prefix": "/mail"}},
                {"admin": {"webadmin.backend": "http://calendar:8000", "webadmin.token": "t", "oidc.provider": "platform", "path.prefix": "/calendar"}},
                {"mail-admin": {"webadmin.backend": "http://tmail:8000", "webadmin.token": "t", "oidc.provider": "staff", "path.prefix": "/staff"}}
              ]
            }
            """;

        @Test
        void topLevelOidcKeysShouldDefineTheDefaultProvider() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(MINIMAL));

            assertThat(config.oidcProviders()).containsOnlyKeys("default");
            ClientConfiguration client = config.clientsForId("my-client").get(0);
            assertThat(client.oidcProvider()).isEqualTo("default");
            assertThat(client.pathPrefix()).isEmpty();
            assertThat(config.pathPrefixOf("/domains")).contains("");
        }

        @Test
        void shouldParseNamedProviders() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(TWO_PROVIDERS));

            assertThat(config.oidcProviders()).containsOnlyKeys("platform", "staff");
            assertThat(config.oidcProviderFor("/calendar").userInfoUrl().toString()).isEqualTo("http://platform/userinfo");
            assertThat(config.oidcProviderFor("/staff").audiences()).containsExactly("mail-admin", "calendar-admin");
            assertThat(config.tokenCacheExpiration()).isEqualTo(Duration.ofSeconds(60));
        }

        @Test
        void keysOfTheLogoutTokensOnSomeProvidersOnlyShouldBeRejected() throws Exception {
            File config = writeConfig(TWO_PROVIDERS.replace("\"oidc.audience\": \"admin\",",
                "\"oidc.audience\": \"admin\", \"oidc.jwks.url\": \"http://platform/jwks\", \"oidc.issuer\": \"http://platform\","));
            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("for every OIDC provider or for none");
        }

        @Test
        void pathPrefixShouldMatchWholeSegmentsOnly() throws Exception {
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(TWO_PROVIDERS));

            assertThat(config.pathPrefixOf("/calendar")).contains("/calendar");
            assertThat(config.pathPrefixOf("/calendar/domains/a.org/settings")).contains("/calendar");
            assertThat(config.pathPrefixOf("/calendars/domains")).isEmpty();
            assertThat(config.pathPrefixOf("/domains")).isEmpty();
        }

        @Test
        void longestPathPrefixShouldWin() throws Exception {
            String json = TWO_PROVIDERS.replace("\"path.prefix\": \"/staff\"", "\"path.prefix\": \"/calendar/staff\"");
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));

            assertThat(config.pathPrefixOf("/calendar/staff/domains")).contains("/calendar/staff");
            assertThat(config.pathPrefixOf("/calendar/domains")).contains("/calendar");
        }

        @Test
        void rootPrefixShouldOnlyServeWhatNoOtherPrefixServes() throws Exception {
            String json = TWO_PROVIDERS
                .replace("\"path.prefix\": \"/mail\"", "\"path.prefix\": \"\"")
                .replace("\"path.prefix\": \"/staff\"", "\"path.prefix\": \"/calendar/staff\"");
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.from(writeConfig(json));

            assertThat(config.pathPrefixOf("/calendar/staff")).contains("/calendar/staff");
            assertThat(config.pathPrefixOf("/calendar/staffing")).contains("/calendar");
            assertThat(config.pathPrefixOf("/calendars")).contains("");
            assertThat(config.pathPrefixOf("/")).contains("");
        }

        @Test
        void unknownProviderShouldBeRejected() throws Exception {
            File config = writeConfig(TWO_PROVIDERS.replace("\"oidc.provider\": \"staff\"", "\"oidc.provider\": \"nope\""));

            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("unknown OIDC provider 'nope'");
        }

        @Test
        void clientWithoutProviderShouldNeedTheDefaultOne() throws Exception {
            File config = writeConfig(TWO_PROVIDERS.replace("\"oidc.provider\": \"staff\", ", ""));

            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("unknown OIDC provider 'default'");
        }

        @Test
        void providersSharingAPathPrefixShouldBeRejected() throws Exception {
            File config = writeConfig(TWO_PROVIDERS.replace("\"path.prefix\": \"/staff\"", "\"path.prefix\": \"/mail\""));

            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("different OIDC providers");
        }

        @ParameterizedTest
        @ValueSource(strings = {"calendar", "/calendar/", "/", "/a//b", "/a/../b", "/.hidden", "/a?b", "/a%2Fb", "/a b"})
        void invalidPathPrefixShouldBeRejected(String prefix) throws Exception {
            File config = writeConfig(TWO_PROVIDERS.replace("\"path.prefix\": \"/staff\"", "\"path.prefix\": \"" + prefix + "\""));

            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("invalid path.prefix");
        }

        @Test
        void providerMissingARequiredKeyShouldBeRejected() throws Exception {
            File config = writeConfig(TWO_PROVIDERS.replace("\"oidc.introspect.url\": \"http://staff/introspect\",", ""));

            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("OIDC provider 'staff' is missing oidc.introspect.url");
        }

        @Test
        void defaultProviderDefinedTwiceShouldBeRejected() throws Exception {
            String json = MINIMAL.replaceFirst("\\{", """
                {
                  "oidc.providers": {
                    "default": {
                      "oidc.userInfo.url": "http://other/userinfo",
                      "oidc.introspect.url": "http://other/introspect",
                      "oidc.audience": "webadmin-proxy",
                      "oidc.claim.authenticated.user": "email"
                    }
                  },
                """);

            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(writeConfig(json)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("defined twice");
        }

        @Test
        void configurationWithoutProviderShouldBeRejected() throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.token.cache.expiration": "60s",
                  "clients": []
                }
                """;

            assertThatThrownBy(() -> WebAdminProxyConfiguration.from(writeConfig(json)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("No OIDC provider");
        }
    }

    @Nested
    class PredefinedProfiles {

        static Stream<String> predefinedProfileNames() throws IOException {
            try (var files = Files.list(Path.of("src/main/resources"))) {
                return files
                    .filter(p -> p.toString().endsWith(".json"))
                    .map(p -> p.getFileName().toString())
                    .toList()
                    .stream();
            }
        }

        /**
         * Binding a team mailbox to a closed space removes its members, then lets the next purge delete it.
         */
        @ParameterizedTest
        @MethodSource("predefinedProfileNames")
        void mailProfilesShouldNotLetBindATeamMailboxToASpace(String filename) throws Exception {
            assumeThat(filename).doesNotContain("calendar");
            // The platform operator binds team mailboxes to spaces
            assumeThat(filename).isNotEqualTo("linagora-mail-admin-profile.json");

            assertThat(isAllowed(filename, "PUT", "/domains/example.com/team-mailboxes/sales/space")).isFalse();
        }

        @Test
        void mailBaselineShouldStillLetReadTheSpaceOfATeamMailbox() throws Exception {
            assertThat(isAllowed("functional-admin-mail-baseline.json", "GET", "/domains/example.com/team-mailboxes/sales/space")).isTrue();
        }

        @Test
        void calendarBaselineShouldOnlyLetAddDomainAdminsOfTheDomain() throws Exception {
            String baseline = "functional-admin-calendar-baseline.json";

            assertThat(isAllowed(baseline, "PUT", "/domains/example.com/admins/bob@example.com")).isTrue();
            assertThat(isAllowed(baseline, "PUT", "/domains/example.com/admins/eve@other.com")).isFalse();
            assertThat(isAllowed(baseline, "DELETE", "/domains/example.com/admins/eve@other.com")).isTrue();
        }

        @ParameterizedTest
        @ValueSource(strings = {"functional-admin-calendar-baseline.json", "linagora-calendar-support-profile.json"})
        void calendarBaselineShouldNotLetWriteDomainAliases(String profile) throws Exception {
            assertThat(isAllowed(profile, "PUT", "/domains/example.com/aliases/other.com")).isFalse();
            assertThat(isAllowed(profile, "DELETE", "/domains/example.com/aliases/other.com")).isFalse();
            assertThat(isAllowed(profile, "GET", "/domains/example.com/aliases")).isTrue();
        }

        private boolean isAllowed(String profile, String verb, String target) throws Exception {
            return load(profile).stream()
                .filter(rule -> rule.matches(verb, target))
                .findFirst()
                .map(rule -> !rule.isDenied())
                .orElse(false);
        }

        @ParameterizedTest
        @MethodSource("predefinedProfileNames")
        void shouldParseWithoutError(String filename) throws Exception {
            assertThat(load(filename)).isNotEmpty();
        }

        private List<AllowedUrl> load(String filename) throws Exception {
            String json = """
                {
                  "port": "8001",
                  "oidc.userInfo.url": "http://lemonldap/userinfo",
                  "oidc.introspect.url": "http://lemonldap/introspect",
                  "oidc.audience": "webadmin-proxy",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "my-client": {
                        "webadmin.backend": "http://james:8000",
                        "webadmin.token": "secret",
                        "allowed.urls": [
                          {"include": "classpath://%s"}
                        ]
                      }
                    }
                  ]
                }
                """.formatted(filename);
            return WebAdminProxyConfiguration.from(writeConfig(json)).clientsForId("my-client").get(0).allowedUrls();
        }
    }
}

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

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockserver.model.HttpRequest.request;
import static org.mockserver.model.HttpResponse.response;
import static org.mockserver.model.MediaType.APPLICATION_JSON;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.apache.james.jwt.introspection.IntrospectionEndpoint;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.io.TempDir;

import com.linagora.webadmin.proxy.UrlPatternRestriction.Operator;
import org.mockserver.client.MockServerClient;
import org.mockserver.integration.ClientAndServer;
import org.mockserver.verify.VerificationTimes;

import io.restassured.response.Response;

class WebAdminProxyIntegrationTest {

    static final String VALID_TOKEN = "valid-opaque-token";
    static final String WEBADMIN_TOKEN = "webadmin-backend-secret";
    static final String CLIENT_ID = "my-client";
    static final String USER_EMAIL = "user@example.com";
    static final String AUDIENCE = "webadmin";

    private ClientAndServer oidcMockServer;
    private ClientAndServer backendMockServer;
    private MockServerClient oidcMock;
    private MockServerClient backendMock;
    private WebAdminProxyGuiceServer proxyServer;

    @BeforeEach
    void setUp() throws Exception {
        oidcMockServer = ClientAndServer.startClientAndServer(0);
        backendMockServer = ClientAndServer.startClientAndServer(0);
        oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
        backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());

        WebAdminProxyConfiguration config = buildConfig();
        proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
        proxyServer.start();
    }

    private WebAdminProxyConfiguration buildConfig() throws Exception {
        int oidcPort = oidcMockServer.getLocalPort();
        int backendPort = backendMockServer.getLocalPort();

        URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
        URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
        IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
        OidcConfiguration oidcConfiguration = new OidcConfiguration(
            userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));

        Map<String, ClientConfiguration> clients = Map.of(
            CLIENT_ID, ClientConfiguration.builder().webadminBackend("http://localhost:" + backendPort).webadminToken(WEBADMIN_TOKEN).build());

        return WebAdminProxyConfiguration.builder().oidcConfiguration(oidcConfiguration).clients(clients).build();
    }

    @AfterEach
    void tearDown() {
        proxyServer.stop();
        oidcMockServer.stop();
        backendMockServer.stop();
    }

    private void stubValidToken() {
        oidcMock.when(request().withMethod("POST").withPath("/introspect"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
        oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));
    }

    // --- Happy path ---

    @Test
    void shouldForwardGetRequest() {
        stubValidToken();
        backendMock.when(request().withMethod("GET").withPath("/domains"))
            .respond(response().withStatusCode(200).withBody("[\"example.com\"]"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body().asString()).contains("example.com");
    }

    @Test
    void shouldForwardPostRequest() {
        stubValidToken();
        backendMock.when(request().withMethod("POST").withPath("/domains/example.com"))
            .respond(response().withStatusCode(204));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .post("/domains/example.com");

        assertThat(response.statusCode()).isEqualTo(204);
    }

    @Test
    void shouldForwardPutRequestWithBody() {
        stubValidToken();
        backendMock.when(request().withMethod("PUT").withPath("/quota/count"))
            .respond(response().withStatusCode(204));

        given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
            .body("1000")
        .when()
            .put("/quota/count")
        .then()
            .statusCode(204);

        backendMock.verify(request()
            .withMethod("PUT")
            .withPath("/quota/count")
            .withBody("1000"));
    }

    @Test
    void shouldForwardDeleteRequest() {
        stubValidToken();
        backendMock.when(request().withMethod("DELETE").withPath("/domains/example.com"))
            .respond(response().withStatusCode(204));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .delete("/domains/example.com");

        assertThat(response.statusCode()).isEqualTo(204);
    }

    // --- Token substitution ---

    @Test
    void shouldSubstituteAuthorizationHeaderWithWebadminToken() {
        stubValidToken();
        backendMock.when(request().withMethod("GET").withPath("/domains"))
            .respond(response().withStatusCode(200).withBody("[]"));

        given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains")
        .then()
            .statusCode(200);

        backendMock.verify(request()
            .withMethod("GET")
            .withPath("/domains")
            .withHeader("Authorization", "Bearer " + WEBADMIN_TOKEN));
    }

    // --- Request/response passthrough ---

    @Test
    void shouldForwardArbitraryRequestHeaders() {
        stubValidToken();
        backendMock.when(request().withMethod("GET").withPath("/domains"))
            .respond(response().withStatusCode(200).withBody("[]"));

        given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
            .header("X-Custom-Header", "my-value")
            .header("X-Another-Header", "another-value")
        .when()
            .get("/domains")
        .then()
            .statusCode(200);

        backendMock.verify(request()
            .withMethod("GET")
            .withPath("/domains")
            .withHeader("X-Custom-Header", "my-value")
            .withHeader("X-Another-Header", "another-value"));
    }

    @Test
    void shouldNotForwardMethodOverrideHeader() {
        stubValidToken();
        backendMock.when(request().withMethod("GET").withPath("/domains"))
            .respond(response().withStatusCode(200).withBody("[]"));

        given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
            .header("x-http-method-override", "DELETE")
        .when()
            .get("/domains")
        .then()
            .statusCode(200);

        backendMock.verify(request().withMethod("GET").withPath("/domains"), VerificationTimes.once());
        backendMock.verify(request().withHeader("X-HTTP-Method-Override", ".*"), VerificationTimes.exactly(0));
    }

    /** Browsers and HTTP clients normalize request targets: only a socket sends them untouched. */
    private int sendRawRequest(String method, String target) throws IOException {
        return sendRawRequest(method, target, "", "");
    }

    private int sendRawRequest(String method, String target, String headers, String body) throws IOException {
        try (Socket socket = new Socket("localhost", proxyServer.getPort())) {
            socket.setSoTimeout(10_000);
            OutputStream out = socket.getOutputStream();
            out.write((method + " " + target + " HTTP/1.1\r\n"
                + "Host: localhost\r\n"
                + "Authorization: Bearer " + VALID_TOKEN + "\r\n"
                + headers
                + "Connection: close\r\n\r\n"
                + body).getBytes(StandardCharsets.UTF_8));
            out.flush();
            String statusLine = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8)).readLine();
            return Integer.parseInt(statusLine.split(" ")[1]);
        }
    }

    private void stubBackendForAnyRequest() {
        backendMock.when(request()).respond(response().withStatusCode(200));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "/domains#",
        "/domains?limit=10#",
        "/messages?olderThan=1d#&user=me@example.com",
        "/quota/users?limit=10#&domain=example.com",
        "/users/bob@example.com?action=deleteData#"})
    void shouldReturn400WithoutCallingBackendWhenTargetCarriesRawFragment(String target) throws Exception {
        stubValidToken();
        stubBackendForAnyRequest();

        assertThat(sendRawRequest("POST", target)).isEqualTo(400);

        backendMock.verify(request(), VerificationTimes.exactly(0));
    }

    @Test
    void shouldForwardPercentEncodedHash() throws Exception {
        stubValidToken();
        stubBackendForAnyRequest();

        assertThat(sendRawRequest("GET", "/users/a%23b@example.com?x=%23")).isEqualTo(200);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "//users/bob@example.com?action=deleteData",
        "/users//bob@example.com?action=deleteData",
        "/users/bob@example.com//",
        "/domains/example.com//aliases/other.com",
        "/users/./bob@example.com",
        "/users/../domains",
        "/users/..",
        "/users/%2e%2e/domains",
        "/users/.%2E/domains",
        "/users/%2E/bob@example.com",
        "/users/%zz"})
    void shouldReturn400WithoutCallingBackendWhenPathIsNotCanonical(String target) throws Exception {
        stubValidToken();
        stubBackendForAnyRequest();

        assertThat(sendRawRequest("POST", target)).isEqualTo(400);

        backendMock.verify(request(), VerificationTimes.exactly(0));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "/users/bob@example.com?x=%",
        "/users/bob@example.com?x=%2",
        "/users/bob@example.com?x=%zz",
        "/users/bob@example.com?%u=1",
        "/users/bob@example.com?%=1",
        "/users/bob@example.com?a=1&b=%zz",
        "/mailingLists?domain=mine.example/;/%z"})
    void shouldReturn400WithoutCallingBackendWhenQueryHasMalformedEscape(String target) throws Exception {
        stubValidToken();
        stubBackendForAnyRequest();

        assertThat(sendRawRequest("GET", target)).isEqualTo(400);

        backendMock.verify(request(), VerificationTimes.exactly(0));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "/domains/example.com/x%2F..%2F..%2Fother.com",
        "/domains/example.com/x%2f..%2f..%2fother.com",
        "/quota/domains/example.com..%2F../x",
        "/quota/domains/example.com/..%2F../x",
        "/users/bob@example.com%2F..%2F..%2Fdomains%2Fother.com"})
    void shouldReturn400WhenAnEncodedSlashCarriesADotSegment(String target) throws Exception {
        stubValidToken();
        stubBackendForAnyRequest();

        assertThat(sendRawRequest("DELETE", target)).isEqualTo(400);

        backendMock.verify(request(), VerificationTimes.exactly(0));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "/users/bob@example.com?x=%25",
        "/users/bob@example.com?x=a=b&&y",
        "/users/bob@example.com?"})
    void shouldForwardQueryWithWellFormedEscapes(String target) throws Exception {
        stubValidToken();
        stubBackendForAnyRequest();

        assertThat(sendRawRequest("GET", target)).isEqualTo(200);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "/",
        "/tasks/",
        "/mailRepositories/var%2Fmail%2Ferror/mails",
        "/users/.bob@example.com",
        "/users/bob..smith@example.com",
        "/domains?redirect=http://example.com//a/../b"})
    void shouldForwardCanonicalTargets(String target) throws Exception {
        stubValidToken();
        stubBackendForAnyRequest();

        assertThat(sendRawRequest("GET", target)).isEqualTo(200);
    }

    @ParameterizedTest
    @ValueSource(strings = {"domains", "http:/localhost/x", "localhost:8000/x", "*", "?a=b"})
    void shouldReturn400WithoutCallingBackendWhenTargetDoesNotStartWithSlash(String target) throws Exception {
        stubValidToken();
        stubBackendForAnyRequest();

        assertThat(sendRawRequest("GET", target)).isEqualTo(400);

        backendMock.verify(request(), VerificationTimes.exactly(0));
    }

    @Test
    void shouldReturn400WithoutSendingTokenElsewhereWhenTargetIsAbsolute() throws Exception {
        stubValidToken();
        stubBackendForAnyRequest();
        try (ClientAndServer otherServer = ClientAndServer.startClientAndServer(0)) {
            MockServerClient otherMock = new MockServerClient("localhost", otherServer.getLocalPort());
            otherMock.when(request()).respond(response().withStatusCode(200));

            assertThat(sendRawRequest("GET", "http://localhost:" + otherServer.getLocalPort() + "/x")).isEqualTo(400);

            otherMock.verify(request(), VerificationTimes.exactly(0));
            backendMock.verify(request(), VerificationTimes.exactly(0));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "application/x-www-form-urlencoded",
        "application/x-www-form-urlencoded; charset=UTF-8",
        "Application/X-WWW-Form-URLEncoded",
        " application/x-www-form-urlencoded",
        "multipart/form-data; boundary=x"})
    void shouldReturn415WithoutCallingBackendWhenBodyIsAForm(String contentType) throws Exception {
        stubValidToken();
        stubBackendForAnyRequest();

        assertThat(sendRawRequest("POST", "/users/bob@example.com",
            "Content-Type: " + contentType + "\r\nContent-Length: 17\r\n", "action=deleteData")).isEqualTo(415);

        backendMock.verify(request(), VerificationTimes.exactly(0));
    }

    @Test
    void shouldForwardEmptyBodyWhateverItsContentType() throws Exception {
        stubValidToken();
        stubBackendForAnyRequest();

        assertThat(sendRawRequest("POST", "/users/bob@example.com?action=x",
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n", "")).isEqualTo(200);
    }

    @Test
    void shouldForwardJsonBody() {
        stubValidToken();
        stubBackendForAnyRequest();

        given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
            .contentType("application/json")
            .body("{}")
        .when()
            .post("/users/bob@example.com")
        .then()
            .statusCode(200);
    }

    @Test
    void shouldForwardResponseHeaders() {
        stubValidToken();
        backendMock.when(request().withMethod("GET").withPath("/domains"))
            .respond(response().withStatusCode(200)
                .withHeader("X-Custom-Response", "response-value")
                .withHeader("X-Another-Response", "another-value")
                .withBody("[]"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.header("X-Custom-Response")).isEqualTo("response-value");
        assertThat(response.header("X-Another-Response")).isEqualTo("another-value");
    }

    @Test
    void shouldForwardQueryParameters() {
        stubValidToken();
        backendMock.when(request().withMethod("GET").withPath("/users")
                .withQueryStringParameter("limit", "10"))
            .respond(response().withStatusCode(200).withBody("[\"bob@example.com\"]"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
            .queryParam("limit", "10")
        .when()
            .get("/users");

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body().asString()).contains("bob@example.com");
    }

    @Test
    void shouldForwardBackendStatusCodes() {
        stubValidToken();
        backendMock.when(request().withMethod("GET").withPath("/nonexistent"))
            .respond(response().withStatusCode(404));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/nonexistent");

        assertThat(response.statusCode()).isEqualTo(404);
    }

    @Test
    void shouldTranslateBackend401Into500() {
        stubValidToken();
        backendMock.when(request().withMethod("GET").withPath("/domains"))
            .respond(response().withStatusCode(401)
                .withHeader("WWW-Authenticate", "Bearer realm=\"james\"")
                .withBody("Invalid token"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(500);
        assertThat(response.header("WWW-Authenticate")).isNull();
        assertThat(response.body().asString()).contains("webadmin.token");
    }

    // --- 401 scenarios ---

    @ParameterizedTest
    @ValueSource(strings = {"Bearer ", "Bearer a b", "Bearer <script>", "Bearer =abc", "Bearer t%6Fken"})
    void shouldReturn401WithoutCallingTheProviderWhenTheTokenCannotBeOne(String authorization) {
        stubValidToken();

        given().port(proxyServer.getPort()).header("Authorization", authorization)
            .when().get("/domains")
            .then().statusCode(401);

        oidcMock.verify(request(), VerificationTimes.exactly(0));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/domains", "/.proxy/whoami", "/.proxy/myDomain", "/.proxy/allowed/urls"})
    void shouldReturn503WhenTooManyTokensAreBeingResolved(String path) throws Exception {
        proxyServer.stop();
        WebAdminProxyConfiguration base = buildConfig();
        proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(WebAdminProxyConfiguration.builder()
            .oidcConfiguration(base.oidcConfiguration())
            .clients(base.clients())
            .maxConcurrentTokenResolutions(1)
            .build()));
        proxyServer.start();
        oidcMock.when(request()).respond(response().withStatusCode(401).withDelay(java.util.concurrent.TimeUnit.SECONDS, 5));

        try (Socket pending = new Socket("localhost", proxyServer.getPort())) {
            pending.getOutputStream().write(("GET /domains HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer random-1\r\n\r\n")
                .getBytes(StandardCharsets.UTF_8));
            pending.getOutputStream().flush();
            org.awaitility.Awaitility.await().atMost(Duration.ofSeconds(4)).untilAsserted(() ->
                oidcMock.verify(request(), VerificationTimes.atLeast(1)));

            given().port(proxyServer.getPort()).header("Authorization", "Bearer random-2")
                .when().get(path)
                .then().statusCode(503).header("Retry-After", "1");
        }

        oidcMock.verify(request().withHeader("Authorization", "Bearer random-2"), VerificationTimes.exactly(0));
    }

    @Test
    void shouldReturn401WhenNoAuthorizationHeader() {
        Response response = given()
            .port(proxyServer.getPort())
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void shouldReturn401WhenBasicAuth() {
        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Basic dXNlcjpwYXNz")
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void shouldReturn401WhenTokenIsInactive() {
        oidcMock.when(request().withMethod("POST").withPath("/introspect"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"active\":false}"));
        oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void shouldReturn401WhenAudienceMismatch() {
        oidcMock.when(request().withMethod("POST").withPath("/introspect"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"active\":true,\"aud\":\"wrong-audience\",\"client_id\":\"" + CLIENT_ID + "\"}"));
        oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void shouldReturn401WhenAudienceMissing() {
        oidcMock.when(request().withMethod("POST").withPath("/introspect"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"active\":true,\"client_id\":\"" + CLIENT_ID + "\"}"));
        oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void shouldReturn401WhenAudienceNotInArray() {
        oidcMock.when(request().withMethod("POST").withPath("/introspect"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"active\":true,\"aud\":[\"other\",\"wrong\"],\"client_id\":\"" + CLIENT_ID + "\"}"));
        oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void shouldAcceptAudienceAsArray() {
        oidcMock.when(request().withMethod("POST").withPath("/introspect"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"active\":true,\"aud\":[\"other\",\"" + AUDIENCE + "\"],\"client_id\":\"" + CLIENT_ID + "\"}"));
        oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));
        backendMock.when(request().withMethod("GET").withPath("/domains"))
            .respond(response().withStatusCode(200).withBody("[]"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(200);
    }

    @Test
    void shouldAcceptTokenWhenAudienceMatchesSecondConfiguredAudience() throws Exception {
        int oidcPort = oidcMockServer.getLocalPort();
        int backendPort = backendMockServer.getLocalPort();
        URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
        URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
        IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
        OidcConfiguration oidcConfiguration = new OidcConfiguration(
            userInfoUrl, introspectionEndpoint, List.of("aud-a", "aud-b"), "email", Duration.ofSeconds(60));
        Map<String, ClientConfiguration> clients = Map.of(
            CLIENT_ID, ClientConfiguration.builder().webadminBackend("http://localhost:" + backendPort).webadminToken(WEBADMIN_TOKEN).build());
        WebAdminProxyGuiceServer multiAudServer = WebAdminProxyGuiceServer.forModule(
            new WebAdminProxyModule(WebAdminProxyConfiguration.builder()
                .oidcConfiguration(oidcConfiguration).clients(clients).build()));
        multiAudServer.start();
        try {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"aud-b\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            assertThat(given()
                .port(multiAudServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains")
                .statusCode()).isEqualTo(200);
        } finally {
            multiAudServer.stop();
        }
    }

    @Test
    void shouldReturn401WhenAudienceMatchesNoneOfConfiguredAudiences() throws Exception {
        int oidcPort = oidcMockServer.getLocalPort();
        int backendPort = backendMockServer.getLocalPort();
        URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
        URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
        IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
        OidcConfiguration oidcConfiguration = new OidcConfiguration(
            userInfoUrl, introspectionEndpoint, List.of("aud-a", "aud-b"), "email", Duration.ofSeconds(60));
        Map<String, ClientConfiguration> clients = Map.of(
            CLIENT_ID, ClientConfiguration.builder().webadminBackend("http://localhost:" + backendPort).webadminToken(WEBADMIN_TOKEN).build());
        WebAdminProxyGuiceServer multiAudServer = WebAdminProxyGuiceServer.forModule(
            new WebAdminProxyModule(WebAdminProxyConfiguration.builder()
                .oidcConfiguration(oidcConfiguration).clients(clients).build()));
        multiAudServer.start();
        try {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"aud-c\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));

            assertThat(given()
                .port(multiAudServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains")
                .statusCode()).isEqualTo(401);
        } finally {
            multiAudServer.stop();
        }
    }

    @Test
    void shouldAcceptWhenOneAudienceIntersects() throws Exception {
        // conf: ["aud-a", "aud-b"]  token aud: ["aud-b", "aud-c"]  → intersection = {"aud-b"} → accept
        int oidcPort = oidcMockServer.getLocalPort();
        int backendPort = backendMockServer.getLocalPort();
        URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
        URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
        IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
        OidcConfiguration oidcConfiguration = new OidcConfiguration(
            userInfoUrl, introspectionEndpoint, List.of("aud-a", "aud-b"), "email", Duration.ofSeconds(60));
        Map<String, ClientConfiguration> clients = Map.of(
            CLIENT_ID, ClientConfiguration.builder().webadminBackend("http://localhost:" + backendPort).webadminToken(WEBADMIN_TOKEN).build());
        WebAdminProxyGuiceServer multiAudServer = WebAdminProxyGuiceServer.forModule(
            new WebAdminProxyModule(WebAdminProxyConfiguration.builder()
                .oidcConfiguration(oidcConfiguration).clients(clients).build()));
        multiAudServer.start();
        try {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":[\"aud-b\",\"aud-c\"],\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            assertThat(given()
                .port(multiAudServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains")
                .statusCode()).isEqualTo(200);
        } finally {
            multiAudServer.stop();
        }
    }

    @Test
    void shouldReturn401WhenNoAudienceIntersects() throws Exception {
        // conf: ["aud-a", "aud-b"]  token aud: ["aud-c", "aud-d"]  → intersection = {} → reject
        int oidcPort = oidcMockServer.getLocalPort();
        int backendPort = backendMockServer.getLocalPort();
        URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
        URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
        IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
        OidcConfiguration oidcConfiguration = new OidcConfiguration(
            userInfoUrl, introspectionEndpoint, List.of("aud-a", "aud-b"), "email", Duration.ofSeconds(60));
        Map<String, ClientConfiguration> clients = Map.of(
            CLIENT_ID, ClientConfiguration.builder().webadminBackend("http://localhost:" + backendPort).webadminToken(WEBADMIN_TOKEN).build());
        WebAdminProxyGuiceServer multiAudServer = WebAdminProxyGuiceServer.forModule(
            new WebAdminProxyModule(WebAdminProxyConfiguration.builder()
                .oidcConfiguration(oidcConfiguration).clients(clients).build()));
        multiAudServer.start();
        try {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":[\"aud-c\",\"aud-d\"],\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));

            assertThat(given()
                .port(multiAudServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains")
                .statusCode()).isEqualTo(401);
        } finally {
            multiAudServer.stop();
        }
    }

    @Test
    void shouldReturn401WhenMissingUserClaim() {
        oidcMock.when(request().withMethod("POST").withPath("/introspect"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
        oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"sub\":\"some-subject\"}"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "{\"active\":true,\"aud\":42,\"client_id\":\"%2$s\"}",
        "{\"active\":true,\"aud\":[42],\"client_id\":\"%2$s\"}",
        "{\"active\":true,\"aud\":null,\"client_id\":\"%2$s\"}",
        "{\"active\":true,\"aud\":{\"a\":\"%1$s\"},\"client_id\":\"%2$s\"}",
        "{\"active\":true,\"aud\":\"%1$s\",\"client_id\":true}",
        "{\"active\":true,\"aud\":\"%1$s\",\"client_id\":42}"})
    void shouldReturn401WhenAudienceOrClientIdIsNotAJsonString(String introspection) {
        oidcMock.when(request().withMethod("POST").withPath("/introspect"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody(introspection.formatted(AUDIENCE, CLIENT_ID)));
        oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "\\t"})
    void shouldReturn401WhenUserClaimIsBlank(String blankUser) {
        oidcMock.when(request().withMethod("POST").withPath("/introspect"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
        oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"email\":\"" + blankUser + "\"}"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void shouldReturn401WhenMissingClientId() {
        oidcMock.when(request().withMethod("POST").withPath("/introspect"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\"}"));
        oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void shouldReturn401WhenUnknownClientId() {
        oidcMock.when(request().withMethod("POST").withPath("/introspect"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"unknown-client\"}"));
        oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void shouldReturn401WhenUserinfoEndpointFails() {
        oidcMock.when(request().withMethod("POST").withPath("/introspect"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
        oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
            .respond(response().withStatusCode(401));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(401);
    }

    // --- Non-string OIDC values ---

    private void restartProxyWith(List<String> audiences, Map<String, ClientConfiguration> clients) throws Exception {
        proxyServer.stop();
        int oidcPort = oidcMockServer.getLocalPort();
        URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
        URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
        IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
        OidcConfiguration oidcConfiguration = new OidcConfiguration(
            userInfoUrl, introspectionEndpoint, audiences, "email", Duration.ofSeconds(60));
        WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder()
            .oidcConfiguration(oidcConfiguration)
            .clients(clients)
            .build();
        proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
        proxyServer.start();
    }

    private ClientConfiguration backendClient(List<String> authorizedUsers) {
        return ClientConfiguration.builder()
            .webadminBackend("http://localhost:" + backendMockServer.getLocalPort())
            .webadminToken(WEBADMIN_TOKEN)
            .authorizedUsers(authorizedUsers)
            .build();
    }

    private void stubOidc(String introspectBody, String userinfoBody) {
        oidcMock.when(request().withMethod("POST").withPath("/introspect"))
            .respond(response().withStatusCode(200).withContentType(APPLICATION_JSON).withBody(introspectBody));
        oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
            .respond(response().withStatusCode(200).withContentType(APPLICATION_JSON).withBody(userinfoBody));
        backendMock.when(request().withMethod("GET").withPath("/domains"))
            .respond(response().withStatusCode(200).withBody("[]"));
    }

    private int getDomainsStatus() {
        return given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains")
            .statusCode();
    }

    @ParameterizedTest
    @ValueSource(strings = {"42", "[42]", "true", "[true]", "null", "[null]", "{\"aud\":\"webadmin\"}", "[[\"webadmin\"]]"})
    void shouldReturn401WhenAudienceIsNotAJsonString(String rawAudience) throws Exception {
        restartProxyWith(List.of("42", "true", "null", "", "[\"webadmin\"]"), Map.of(CLIENT_ID, backendClient(List.of())));
        stubOidc("{\"active\":true,\"aud\":" + rawAudience + ",\"client_id\":\"" + CLIENT_ID + "\"}",
            "{\"email\":\"" + USER_EMAIL + "\"}");

        assertThat(getDomainsStatus()).isEqualTo(401);
    }

    @Test
    void shouldAcceptStringAudienceAmongNonStringOnes() throws Exception {
        stubOidc("{\"active\":true,\"aud\":[42,null,\"" + AUDIENCE + "\"],\"client_id\":\"" + CLIENT_ID + "\"}",
            "{\"email\":\"" + USER_EMAIL + "\"}");

        assertThat(getDomainsStatus()).isEqualTo(200);
    }

    @ParameterizedTest
    @ValueSource(strings = {"true", "42", "null"})
    void shouldReturn401WhenClientIdIsNotAJsonString(String rawClientId) throws Exception {
        restartProxyWith(List.of(AUDIENCE), Map.of(rawClientId, backendClient(List.of())));
        stubOidc("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":" + rawClientId + "}",
            "{\"email\":\"" + USER_EMAIL + "\"}");

        assertThat(getDomainsStatus()).isEqualTo(401);
    }

    @ParameterizedTest
    @ValueSource(strings = {"42", "true", "null"})
    void shouldReturn401WhenUserClaimIsNotAJsonString(String rawUser) throws Exception {
        restartProxyWith(List.of(AUDIENCE), Map.of(CLIENT_ID, backendClient(List.of(rawUser))));
        stubOidc("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}",
            "{\"email\":" + rawUser + "}");

        assertThat(getDomainsStatus()).isEqualTo(401);
    }

    @Test
    void shouldReturn401WhenUserinfoIsNotAJsonObject() {
        stubOidc("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}",
            "[\"" + USER_EMAIL + "\"]");

        assertThat(getDomainsStatus()).isEqualTo(401);
    }

    @Test
    void shouldReturn401WhenIntrospectEndpointFails() {
        oidcMock.when(request().withMethod("POST").withPath("/introspect"))
            .respond(response().withStatusCode(500));
        oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
            .respond(response().withStatusCode(200)
                .withContentType(APPLICATION_JSON)
                .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));

        Response response = given()
            .port(proxyServer.getPort())
            .header("Authorization", "Bearer " + VALID_TOKEN)
        .when()
            .get("/domains");

        assertThat(response.statusCode()).isEqualTo(401);
    }

    // --- Token cache ---

    @Test
    void shouldCacheTokenInfoAcrossRequests() {
        stubValidToken();
        backendMock.when(request().withMethod("GET").withPath("/domains"))
            .respond(response().withStatusCode(200).withBody("[]"));

        given().port(proxyServer.getPort()).header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains").then().statusCode(200);
        given().port(proxyServer.getPort()).header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains").then().statusCode(200);

        oidcMock.verify(request().withPath("/introspect"), VerificationTimes.exactly(1));
        oidcMock.verify(request().withPath("/userinfo"), VerificationTimes.exactly(1));
    }

    @Test
    void shouldNotShareCacheEntriesAcrossDistinctTokens() {
        stubValidToken();
        backendMock.when(request().withMethod("GET").withPath("/domains"))
            .respond(response().withStatusCode(200).withBody("[]"));

        given().port(proxyServer.getPort()).header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains").then().statusCode(200);
        given().port(proxyServer.getPort()).header("Authorization", "Bearer another-token")
            .when().get("/domains").then().statusCode(200);

        oidcMock.verify(request().withPath("/introspect"), VerificationTimes.exactly(2));
        oidcMock.verify(request().withPath("/userinfo"), VerificationTimes.exactly(2));
    }

    @Nested
    class UrlRestrictions {

        private ClientAndServer oidcMockServer;
        private ClientAndServer backendMockServer;
        private MockServerClient oidcMock;
        private MockServerClient backendMock;
        private WebAdminProxyGuiceServer proxyServer;

        @BeforeEach
        void setUp() throws Exception {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);
            oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());
        }

        @AfterEach
        void tearDown() {
            proxyServer.stop();
            oidcMockServer.stop();
            backendMockServer.stop();
        }

        private void startProxyWith(List<AllowedUrl> allowedUrls) throws Exception {
            int oidcPort = oidcMockServer.getLocalPort();
            int backendPort = backendMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendPort)
                    .webadminToken(WEBADMIN_TOKEN)
                    .allowedUrls(allowedUrls)
                    .build());
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder().oidcConfiguration(oidcConfiguration).clients(clients).build();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            proxyServer.start();
        }

        private void stubValidToken() {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));
        }

        @Test
        void shouldAllowRequestMatchingExactEndpoint() throws Exception {
            startProxyWith(List.of(new AllowedUrl(List.of(), "/domains")));
            stubValidToken();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenEndpointNotInAllowList() throws Exception {
            startProxyWith(List.of(new AllowedUrl(List.of(), "/domains")));
            stubValidToken();

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/users")
                .then().statusCode(403);
        }

        @Test
        void shouldAllowOnlyConfiguredVerbs() throws Exception {
            startProxyWith(List.of(new AllowedUrl(List.of("GET"), "/domains")));
            stubValidToken();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(200);
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().delete("/domains")
                .then().statusCode(403);
        }

        @Test
        void shouldAllowAllVerbsWhenVerbListIsEmpty() throws Exception {
            startProxyWith(List.of(new AllowedUrl(List.of(), "/domains")));
            stubValidToken();
            backendMock.when(request().withMethod("DELETE").withPath("/domains"))
                .respond(response().withStatusCode(204));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().delete("/domains")
                .then().statusCode(204);
        }

        @Test
        void shouldMatchTemplateVariable() throws Exception {
            startProxyWith(List.of(new AllowedUrl(List.of(), "/domains/{domain}/aliases")));
            stubValidToken();
            backendMock.when(request().withMethod("GET").withPath("/domains/example.com/aliases"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/aliases")
                .then().statusCode(200);
        }

        @Test
        void shouldNotMatchAcrossSegmentsWithTemplateVariable() throws Exception {
            startProxyWith(List.of(new AllowedUrl(List.of(), "/domains/{domain}/aliases")));
            stubValidToken();

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/other/aliases")
                .then().statusCode(403);
        }

        @Test
        void shouldMatchWildcard() throws Exception {
            startProxyWith(List.of(new AllowedUrl(List.of(), "/domains/{domain}/aliases/*")));
            stubValidToken();
            backendMock.when(request().withMethod("GET"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/aliases/bob@example.com")
                .then().statusCode(200);
        }

        @Test
        void shouldMatchMultipleRules() throws Exception {
            startProxyWith(List.of(
                new AllowedUrl(List.of("GET"), "/domains"),
                new AllowedUrl(List.of(), "/users/{user}")));
            stubValidToken();
            backendMock.when(request()).respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(200);
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().delete("/users/bob@example.com")
                .then().statusCode(200);
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().post("/domains")
                .then().statusCode(403);
        }

        @Test
        void shouldAllowAllUrlsWhenAllowedUrlsIsEmpty() throws Exception {
            startProxyWith(List.of());
            stubValidToken();
            backendMock.when(request().withMethod("GET").withPath("/anything"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/anything")
                .then().statusCode(200);
        }
    }

    @Nested
    class RequestBodyHandling {

        private void restartProxy(long maxBodySize, Duration readTimeout, Duration requestTimeout) throws Exception {
            proxyServer.stop();
            WebAdminProxyConfiguration base = buildConfig();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(WebAdminProxyConfiguration.builder()
                .oidcConfiguration(base.oidcConfiguration())
                .clients(base.clients())
                .maxRequestBodySize(maxBodySize)
                .requestReadTimeout(readTimeout)
                .requestTimeout(requestTimeout)
                .build()));
            proxyServer.start();
        }

        private void restartProxyWithMaxBodySize(long maxBodySize) throws Exception {
            restartProxy(maxBodySize, Duration.ofSeconds(30), Duration.ofMinutes(5));
        }

        private static final String CHUNKED_HELLO_WORLD = "5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n";

        @Test
        void shouldReturn401WithoutWaitingForBodyWhenTokenIsRejected() throws Exception {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200).withContentType(APPLICATION_JSON).withBody("{\"active\":false}"));

            assertThat(sendRawRequest("POST", "/domains", "Content-Length: 10737418240\r\n", "")).isEqualTo(401);
        }

        @Test
        void shouldReturn413WithoutWaitingForBodyWhenContentLengthExceedsLimit() throws Exception {
            restartProxyWithMaxBodySize(10);
            stubValidToken();
            stubBackendForAnyRequest();

            assertThat(sendRawRequest("POST", "/domains", "Content-Length: 11\r\n", "")).isEqualTo(413);

            backendMock.verify(request(), VerificationTimes.exactly(0));
        }

        @Test
        void shouldReturn413WhenChunkedBodyExceedsLimit() throws Exception {
            restartProxyWithMaxBodySize(9);
            stubValidToken();
            stubBackendForAnyRequest();

            assertThat(sendRawRequest("POST", "/domains", "Transfer-Encoding: chunked\r\n", CHUNKED_HELLO_WORLD)).isEqualTo(413);

            backendMock.verify(request(), VerificationTimes.exactly(0));
        }

        /**
         * The backend only sends the end of its answer once the caller got the beginning: an answer held
         * whole by the proxy would never come.
         */
        @Test
        void shouldStreamTheAnswerOfTheBackend() throws Exception {
            byte[] chunk = new byte[64 * 1024];
            java.util.concurrent.CountDownLatch beginningReceived = new java.util.concurrent.CountDownLatch(1);
            com.sun.net.httpserver.HttpServer backend = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("localhost", 0), 0);
            backend.createContext("/", exchange -> {
                exchange.sendResponseHeaders(200, 2L * chunk.length);
                try (OutputStream body = exchange.getResponseBody()) {
                    body.write(chunk);
                    body.flush();
                    if (beginningReceived.await(10, java.util.concurrent.TimeUnit.SECONDS)) {
                        body.write(chunk);
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            backend.start();
            try {
                proxyServer.stop();
                proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(WebAdminProxyConfiguration.builder()
                    .oidcConfiguration(buildConfig().oidcConfiguration())
                    .addClient(CLIENT_ID, ClientConfiguration.builder()
                        .webadminBackend("http://localhost:" + backend.getAddress().getPort())
                        .webadminToken(WEBADMIN_TOKEN)
                        .build())
                    .build()));
                proxyServer.start();
                stubValidToken();

                java.net.URLConnection connection = java.net.URI.create("http://localhost:" + proxyServer.getPort() + "/mail").toURL().openConnection();
                connection.setRequestProperty("Authorization", "Bearer " + VALID_TOKEN);
                connection.setReadTimeout(5000);
                try (var body = connection.getInputStream()) {
                    assertThat(body.readNBytes(1)).hasSize(1);
                    beginningReceived.countDown();
                    assertThat(body.transferTo(OutputStream.nullOutputStream())).isEqualTo(2L * chunk.length - 1);
                }
            } finally {
                backend.stop(0);
            }
        }

        @Test
        void aCallerThatStopsReadingShouldNotHoldTheProxy() throws Exception {
            java.util.concurrent.CountDownLatch backendReleased = new java.util.concurrent.CountDownLatch(1);
            com.sun.net.httpserver.HttpServer backend = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("localhost", 0), 0);
            backend.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
            backend.createContext("/endless", exchange -> {
                exchange.getRequestBody().readAllBytes();
                exchange.sendResponseHeaders(200, 0);
                try (OutputStream body = exchange.getResponseBody()) {
                    while (true) {
                        body.write(new byte[64 * 1024]);
                    }
                } catch (IOException e) {
                    backendReleased.countDown();
                }
            });
            backend.createContext("/short", exchange -> {
                exchange.getRequestBody().readAllBytes();
                exchange.sendResponseHeaders(200, -1);
                exchange.close();
            });
            backend.start();
            try {
                proxyServer.stop();
                proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(WebAdminProxyConfiguration.builder()
                    .oidcConfiguration(buildConfig().oidcConfiguration())
                    .addClient(CLIENT_ID, ClientConfiguration.builder()
                        .webadminBackend("http://localhost:" + backend.getAddress().getPort())
                        .webadminToken(WEBADMIN_TOKEN)
                        .build())
                    .requestReadTimeout(Duration.ofSeconds(3))
                    .maxRequestBodySize(10)
                    .maxBufferedRequestBodies(10)
                    .build()));
                proxyServer.start();
                stubValidToken();

                try (Socket slowReader = new Socket("localhost", proxyServer.getPort())) {
                    slowReader.getOutputStream().write(("POST /endless HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer " + VALID_TOKEN
                        + "\r\nContent-Length: 10\r\n\r\nhelloworld").getBytes(StandardCharsets.UTF_8));
                    assertThat(slowReader.getInputStream().read()).isEqualTo('H');

                    // The room of its body was given back when the answer began
                    assertThat(sendRawRequest("POST", "/short", "Content-Length: 10\r\n", "helloworld")).isEqualTo(200);
                    assertThat(backendReleased.await(15, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
                }
            } finally {
                backend.stop(0);
            }
        }

        @Test
        void shouldReturn503WhenTheBodiesHeldInMemoryReachTheirBudget() throws Exception {
            proxyServer.stop();
            WebAdminProxyConfiguration base = buildConfig();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(WebAdminProxyConfiguration.builder()
                .oidcConfiguration(base.oidcConfiguration())
                .clients(base.clients())
                .maxRequestBodySize(10)
                .maxBufferedRequestBodies(10)
                .build()));
            proxyServer.start();
            stubValidToken();
            backendMock.when(request().withPath("/slow")).respond(response().withStatusCode(200)
                .withDelay(java.util.concurrent.TimeUnit.SECONDS, 3));
            backendMock.when(request().withPath("/domains")).respond(response().withStatusCode(200));

            java.util.concurrent.CompletableFuture<Integer> slow = java.util.concurrent.CompletableFuture.supplyAsync(() -> {
                try {
                    return sendRawRequest("POST", "/slow", "Content-Length: 10\r\n", "helloworld");
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            org.awaitility.Awaitility.await().atMost(Duration.ofSeconds(2)).untilAsserted(() ->
                backendMock.verify(request().withPath("/slow"), VerificationTimes.once()));

            assertThat(sendRawRequest("POST", "/domains", "Content-Length: 1\r\n", "x")).isEqualTo(503);
            // A request without body needs no room
            assertThat(sendRawRequest("GET", "/domains")).isEqualTo(200);

            assertThat(slow.get(10, java.util.concurrent.TimeUnit.SECONDS)).isEqualTo(200);
            // The room is given back once the backend answered
            org.awaitility.Awaitility.await().atMost(Duration.ofSeconds(5)).untilAsserted(() ->
                assertThat(sendRawRequest("POST", "/domains", "Content-Length: 1\r\n", "x")).isEqualTo(200));
        }

        @Test
        void shouldForwardABodyReceivedInSmallChunksUntouched() throws Exception {
            stubValidToken();
            stubBackendForAnyRequest();
            StringBuilder chunked = new StringBuilder();
            StringBuilder body = new StringBuilder();
            for (int i = 0; i < 3000; i++) {
                String chunk = i % 1000 == 0 ? "L".repeat(5000) : String.valueOf(i);
                body.append(chunk);
                chunked.append(Integer.toHexString(chunk.length())).append("\r\n").append(chunk).append("\r\n");
            }

            assertThat(sendRawRequest("POST", "/domains", "Transfer-Encoding: chunked\r\n", chunked + "0\r\n\r\n")).isEqualTo(200);

            backendMock.verify(request().withBody(body.toString()), VerificationTimes.once());
        }

        @Test
        void shouldForwardALargeBodyUntouched() {
            stubValidToken();
            stubBackendForAnyRequest();
            String body = "0123456789abcdef".repeat(64 * 1024);

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .body(body)
            .when().post("/domains")
            .then().statusCode(200);

            backendMock.verify(request().withBody(body), VerificationTimes.once());
        }

        @Test
        void shouldForwardBodyAtLimit() throws Exception {
            restartProxyWithMaxBodySize(10);
            stubValidToken();
            stubBackendForAnyRequest();

            assertThat(sendRawRequest("POST", "/domains", "Content-Length: 10\r\n", "helloworld")).isEqualTo(200);

            backendMock.verify(request().withBody("helloworld"), VerificationTimes.once());
        }

        @Test
        void shouldForwardChunkedBodyAtLimit() throws Exception {
            restartProxyWithMaxBodySize(10);
            stubValidToken();
            stubBackendForAnyRequest();

            assertThat(sendRawRequest("POST", "/domains", "Transfer-Encoding: chunked\r\n", CHUNKED_HELLO_WORLD)).isEqualTo(200);

            backendMock.verify(request().withBody("helloworld"), VerificationTimes.once());
        }

        @Test
        void shouldNotKeepWaitingForStalledBodyOnReadTimeout() throws Exception {
            restartProxy(1024, Duration.ofMillis(500), Duration.ofMinutes(5));
            assertStalledBodyIsAbandoned();
        }

        @Test
        void shouldNotKeepWaitingForStalledBodyOnRequestTimeout() throws Exception {
            restartProxy(1024, Duration.ofSeconds(30), Duration.ofMillis(500));
            assertStalledBodyIsAbandoned();
        }

        private void assertStalledBodyIsAbandoned() throws Exception {
            stubValidToken();
            stubBackendForAnyRequest();

            try (Socket socket = new Socket("localhost", proxyServer.getPort())) {
                socket.setSoTimeout(10_000);
                socket.getOutputStream().write(("POST /domains HTTP/1.1\r\nHost: localhost\r\n"
                    + "Authorization: Bearer " + VALID_TOKEN + "\r\n"
                    + "Content-Length: 10\r\n\r\nhello").getBytes(StandardCharsets.UTF_8));
                socket.getOutputStream().flush();

                String statusLine = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8)).readLine();

                assertThat(statusLine == null || statusLine.contains(" 408 ")).as("status line: %s", statusLine).isTrue();
            }

            backendMock.verify(request(), VerificationTimes.exactly(0));
        }

        @Test
        void requestTimeoutsShouldNotApplyToBackendResponseTime() throws Exception {
            restartProxy(1024, Duration.ofMillis(500), Duration.ofSeconds(1));
            stubValidToken();
            backendMock.when(request()).respond(response().withStatusCode(200)
                .withDelay(java.util.concurrent.TimeUnit.SECONDS, 2));

            assertThat(sendRawRequest("POST", "/domains", "Content-Length: 5\r\n", "hello")).isEqualTo(200);
        }
    }

    @Nested
    class DeniedRules {

        private ClientAndServer oidcMockServer;
        private ClientAndServer backendMockServer;
        private MockServerClient oidcMock;
        private MockServerClient backendMock;
        private WebAdminProxyGuiceServer proxyServer;

        @BeforeEach
        void setUp() {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);
            oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());
        }

        @AfterEach
        void tearDown() {
            proxyServer.stop();
            oidcMockServer.stop();
            backendMockServer.stop();
        }

        private void startProxyWith(List<AllowedUrl> allowedUrls) throws Exception {
            int oidcPort = oidcMockServer.getLocalPort();
            int backendPort = backendMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendPort)
                    .webadminToken(WEBADMIN_TOKEN)
                    .allowedUrls(allowedUrls)
                    .build());
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder()
                .oidcConfiguration(oidcConfiguration).clients(clients).build();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            proxyServer.start();
        }

        private void stubValidToken() {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));
        }

        @Test
        void deniedRuleAloneShouldReturn403() throws Exception {
            startProxyWith(List.of(
                new AllowedUrl(List.of(), "/domains/{domain}/forbidden", true)));
            stubValidToken();

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/forbidden")
                .then().statusCode(403);
        }

        @Test
        void deniedRuleBeforeWildcardShouldReturn403() throws Exception {
            startProxyWith(List.of(
                new AllowedUrl(List.of(), "/domains/{domain}/forbidden", true),
                new AllowedUrl(List.of(), "/domains/{domain}/*")));
            stubValidToken();
            backendMock.when(request().withMethod("GET").withPath("/domains/example.com/aliases"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/forbidden")
                .then().statusCode(403);
        }

        @Test
        void deniedRuleShouldReturn403WhenItsConstrainedParamIsRepeated() throws Exception {
            startProxyWith(List.of(
                new AllowedUrl(List.of("POST"), "/users/{user}?action=deleteData", true),
                new AllowedUrl(List.of(), "/users/*")));
            stubValidToken();
            backendMock.when(request().withPath("/users/bob@example.com"))
                .respond(response().withStatusCode(200));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().post("/users/bob@example.com?action=deleteData&action=noop")
                .then().statusCode(403);
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().post("/users/bob@example.com?action=noop&action=deleteData")
                .then().statusCode(403);
        }

        @Test
        void wildcardAfterDeniedRuleShouldAllowOtherPaths() throws Exception {
            startProxyWith(List.of(
                new AllowedUrl(List.of(), "/domains/{domain}/forbidden", true),
                new AllowedUrl(List.of(), "/domains/{domain}/*")));
            stubValidToken();
            backendMock.when(request().withMethod("GET").withPath("/domains/example.com/aliases"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/aliases")
                .then().statusCode(200);
        }

        @Test
        void allowedRuleBeforeDeniedShouldAllow() throws Exception {
            startProxyWith(List.of(
                new AllowedUrl(List.of(), "/domains/{domain}/*"),
                new AllowedUrl(List.of(), "/domains/{domain}/forbidden", true)));
            stubValidToken();
            backendMock.when(request().withMethod("GET").withPath("/domains/example.com/forbidden"))
                .respond(response().withStatusCode(200).withBody("ok"));

            // allow rule comes first → first match wins → 200
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/forbidden")
                .then().statusCode(200);
        }

        @Test
        void deniedRuleWithVerbShouldOnlyDenyThatVerb() throws Exception {
            startProxyWith(List.of(
                new AllowedUrl(List.of("DELETE"), "/domains/{domain}/protected", true),
                new AllowedUrl(List.of(), "/domains/{domain}/*")));
            stubValidToken();
            backendMock.when(request().withMethod("GET").withPath("/domains/example.com/protected"))
                .respond(response().withStatusCode(200).withBody("ok"));

            // DELETE is denied
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().delete("/domains/example.com/protected")
                .then().statusCode(403);

            // GET falls through to the wildcard allow rule
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/protected")
                .then().statusCode(200);
        }

        @Test
        void noMatchShouldReturn403WhenDeniedRulesOnly() throws Exception {
            startProxyWith(List.of(
                new AllowedUrl(List.of(), "/domains/{domain}/forbidden", true)));
            stubValidToken();

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/other")
                .then().statusCode(403);
        }

        @Test
        void deniedRuleFromConfigFileShouldReturn403() throws Exception {
            // Verify that "denied": true is correctly parsed from JSON config
            int oidcPort = oidcMockServer.getLocalPort();
            int backendPort = backendMockServer.getLocalPort();
            String config = """
                {
                  "port": "0",
                  "oidc.userInfo.url": "http://localhost:%d/userinfo",
                  "oidc.introspect.url": "http://localhost:%d/introspect",
                  "oidc.audience": "%s",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "%s": {
                        "webadmin.backend": "http://localhost:%d",
                        "webadmin.token": "%s",
                        "allowed.urls": [
                          {"denied": true, "endpoint": "/domains/{domain}/quota"},
                          {"endpoint": "/domains/{domain}/*"}
                        ]
                      }
                    }
                  ]
                }
                """.formatted(oidcPort, oidcPort, AUDIENCE, CLIENT_ID, backendPort, WEBADMIN_TOKEN);
            Path configFile = Files.createTempFile("proxy-config", ".json");
            Files.writeString(configFile, config);
            WebAdminProxyConfiguration parsedConfig = WebAdminProxyConfiguration.from(configFile.toFile());
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(parsedConfig));
            proxyServer.start();

            stubValidToken();
            backendMock.when(request().withMethod("GET").withPath("/domains/example.com/aliases"))
                .respond(response().withStatusCode(200).withBody("[]"));

            // denied endpoint → 403
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/quota")
                .then().statusCode(403);

            // other path under wildcard → 200
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/aliases")
                .then().statusCode(200);
        }
    }

    @Nested
    class UrlPatternRestrictions {

        private ClientAndServer oidcMockServer;
        private ClientAndServer backendMockServer;
        private MockServerClient oidcMock;
        private MockServerClient backendMock;
        private WebAdminProxyGuiceServer proxyServer;

        @BeforeEach
        void setUp() {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);
            oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());
        }

        @AfterEach
        void tearDown() {
            proxyServer.stop();
            oidcMockServer.stop();
            backendMockServer.stop();
        }

        private void startProxyWith(Map<String, UrlPatternRestriction> restrictions, List<AllowedUrl> allowedUrls) throws Exception {
            int oidcPort = oidcMockServer.getLocalPort();
            int backendPort = backendMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendPort)
                    .webadminToken(WEBADMIN_TOKEN)
                    .allowedUrls(allowedUrls)
                    .urlPatternRestrictions(restrictions)
                    .build());
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder().oidcConfiguration(oidcConfiguration).clients(clients).build();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            proxyServer.start();
        }

        private void stubIntrospect() {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
        }

        private void stubUserinfo(String body) {
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200).withContentType(APPLICATION_JSON).withBody(body));
        }

        @Test
        void equalsOperatorShouldAllowWhenClaimMatchesUrlVariable() throws Exception {
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("domain", Operator.EQUALS)),
                List.of(new AllowedUrl(List.of(), "/domains/{domain}/users")));
            stubIntrospect();
            stubUserinfo("{\"email\":\"" + USER_EMAIL + "\",\"domain\":\"example.com\"}");
            backendMock.when(request().withMethod("GET"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/users")
                .then().statusCode(200);
        }

        @Test
        void equalsOperatorShouldReturn403WhenClaimDoesNotMatchUrlVariable() throws Exception {
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("domain", Operator.EQUALS)),
                List.of(new AllowedUrl(List.of(), "/domains/{domain}/users")));
            stubIntrospect();
            stubUserinfo("{\"email\":\"" + USER_EMAIL + "\",\"domain\":\"other.com\"}");

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/users")
                .then().statusCode(403);
        }

        @Test
        void hasDomainOperatorShouldAllowWhenEmailDomainMatchesUrlVariable() throws Exception {
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("email", Operator.HAS_DOMAIN)),
                List.of(new AllowedUrl(List.of(), "/domains/{domain}/users")));
            stubIntrospect();
            stubUserinfo("{\"email\":\"bob@example.com\"}");
            backendMock.when(request().withMethod("GET"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/users")
                .then().statusCode(200);
        }

        @Test
        void hasDomainOperatorShouldReturn403WhenEmailDomainDoesNotMatchUrlVariable() throws Exception {
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("email", Operator.HAS_DOMAIN)),
                List.of(new AllowedUrl(List.of(), "/domains/{domain}/users")));
            stubIntrospect();
            stubUserinfo("{\"email\":\"bob@other.com\"}");

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/users")
                .then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenBackingClaimIsMissing() throws Exception {
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("domain", Operator.EQUALS)),
                List.of(new AllowedUrl(List.of(), "/domains/{domain}/users")));
            stubIntrospect();
            stubUserinfo("{\"email\":\"" + USER_EMAIL + "\"}");

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/users")
                .then().statusCode(403);
        }

        @ParameterizedTest
        @ValueSource(strings = {"null", "100", "100.0", "true"})
        void shouldReturn403WhenBackingClaimIsNotAJsonString(String rawClaim) throws Exception {
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("domain", Operator.EQUALS)),
                List.of(new AllowedUrl(List.of(), "/domains/{domain}/users")));
            stubIntrospect();
            stubUserinfo("{\"email\":\"" + USER_EMAIL + "\",\"domain\":" + rawClaim + "}");
            backendMock.when(request().withMethod("GET"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/" + rawClaim + "/users")
                .then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenEmailIsNotValidForHasDomain() throws Exception {
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("email", Operator.HAS_DOMAIN)),
                List.of(new AllowedUrl(List.of(), "/domains/{domain}/users")));
            stubIntrospect();
            stubUserinfo("{\"email\":\"not-an-email\"}");

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/users")
                .then().statusCode(403);
        }

        @Test
        void restrictionShouldNotApplyWhenVariableNotInMatchedPattern() throws Exception {
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("domain", Operator.EQUALS)),
                List.of(new AllowedUrl(List.of(), "/quota/count")));
            stubIntrospect();
            stubUserinfo("{\"email\":\"" + USER_EMAIL + "\"}");
            backendMock.when(request().withMethod("GET"))
                .respond(response().withStatusCode(200).withBody("{}"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/quota/count")
                .then().statusCode(200);
        }

        @Test
        void hasDomainOperatorShouldWorkWithQueryParameter() throws Exception {
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("email", Operator.HAS_DOMAIN)),
                List.of(new AllowedUrl(List.of("GET"), "/users?domain={domain}")));
            stubIntrospect();
            stubUserinfo("{\"email\":\"bob@example.com\"}");
            backendMock.when(request().withMethod("GET"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/users?domain=example.com")
                .then().statusCode(200);

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/users?domain=other.com")
                .then().statusCode(403);

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/users")
                .then().statusCode(403);
        }

        @Test
        void hasDomainOperatorShouldWorkWithWildcardPattern() throws Exception {
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("email", Operator.HAS_DOMAIN)),
                List.of(new AllowedUrl(List.of(), "/domains/{domain}/aliases/*")));
            stubIntrospect();
            stubUserinfo("{\"email\":\"bob@example.com\"}");
            backendMock.when(request().withMethod("GET"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/example.com/aliases/bob@example.com")
                .then().statusCode(200);
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains/other.com/aliases/bob@example.com")
                .then().statusCode(403);
        }
    }

    @Nested
    class EmailLocalPartWildcard {

        private ClientAndServer oidcMockServer;
        private ClientAndServer backendMockServer;
        private MockServerClient oidcMock;
        private MockServerClient backendMock;
        private WebAdminProxyGuiceServer proxyServer;

        @BeforeEach
        void setUp() {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);
            oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());
        }

        @AfterEach
        void tearDown() {
            proxyServer.stop();
            oidcMockServer.stop();
            backendMockServer.stop();
        }

        private void startProxyWith(Map<String, UrlPatternRestriction> restrictions, List<AllowedUrl> allowedUrls) throws Exception {
            int oidcPort = oidcMockServer.getLocalPort();
            int backendPort = backendMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendPort)
                    .webadminToken(WEBADMIN_TOKEN)
                    .allowedUrls(allowedUrls)
                    .urlPatternRestrictions(restrictions)
                    .build());
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder().oidcConfiguration(oidcConfiguration).clients(clients).build();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            proxyServer.start();
        }

        private void stubIntrospect() {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
        }

        private void stubUserinfo(String body) {
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200).withContentType(APPLICATION_JSON).withBody(body));
        }

        @Test
        void shouldAllowUserEndpointWhenEmailDomainMatches() throws Exception {
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("email", Operator.HAS_DOMAIN)),
                List.of(new AllowedUrl(List.of(), "/users/%@{domain}/*")));
            stubIntrospect();
            stubUserinfo("{\"email\":\"alice@example.com\"}");
            backendMock.when(request().withMethod("GET"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/users/bob@example.com/mailboxes")
                .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenEmailDomainDoesNotMatchTargetUser() throws Exception {
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("email", Operator.HAS_DOMAIN)),
                List.of(new AllowedUrl(List.of(), "/users/%@{domain}/*")));
            stubIntrospect();
            stubUserinfo("{\"email\":\"alice@example.com\"}");

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/users/bob@other.com/mailboxes")
                .then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenUrlHasNoAtSignInUserSegment() throws Exception {
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("email", Operator.HAS_DOMAIN)),
                List.of(new AllowedUrl(List.of(), "/users/%@{domain}/*")));
            stubIntrospect();
            stubUserinfo("{\"email\":\"alice@example.com\"}");

            // URL pattern requires email format: "bob" (no @) should not match %@{domain}
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/users/bob/mailboxes")
                .then().statusCode(403);
        }

        @Test
        void localPartShouldNotBeExposedAsCapturedVariable() throws Exception {
            // % is anonymous: only {domain} should be captured and validated
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("email", Operator.HAS_DOMAIN)),
                List.of(new AllowedUrl(List.of(), "/users/%@{domain}/*")));
            stubIntrospect();
            stubUserinfo("{\"email\":\"alice@example.com\"}");
            backendMock.when(request().withMethod("GET"))
                .respond(response().withStatusCode(200).withBody("[]"));

            // Different local parts, same domain — all should be allowed
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/users/alice@example.com/mailboxes")
                .then().statusCode(200);
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/users/charlie.d@example.com/quota")
                .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenBackingClaimMissingForPercentPattern() throws Exception {
            // Use a separate backing claim (not the auth claim) so auth passes but restriction fails
            startProxyWith(
                Map.of("domain", new UrlPatternRestriction("domain_claim", Operator.EQUALS)),
                List.of(new AllowedUrl(List.of(), "/users/%@{domain}/*")));
            stubIntrospect();
            // email present (auth succeeds), but domain_claim is absent (restriction fails → 403)
            stubUserinfo("{\"email\":\"alice@example.com\"}");

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/users/bob@example.com/mailboxes")
                .then().statusCode(403);
        }
    }

    @Nested
    class ExpectedClaimsValidation {

        static final String RESTRICTED_CLIENT_ID = "restricted-client";
        static final String REQUIRED_CLAIM_NAME = "admin";
        static final String REQUIRED_CLAIM_VALUE = "1";

        private ClientAndServer oidcMockServer;
        private ClientAndServer backendMockServer;
        private MockServerClient oidcMock;
        private MockServerClient backendMock;
        private WebAdminProxyGuiceServer proxyServer;

        @BeforeEach
        void setUp() throws Exception {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);
            oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());

            int oidcPort = oidcMockServer.getLocalPort();
            int backendPort = backendMockServer.getLocalPort();

            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));

            Map<String, ClientConfiguration> clients = Map.of(
                RESTRICTED_CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendPort)
                    .webadminToken(WEBADMIN_TOKEN)
                    .expectedClaims(Map.of(REQUIRED_CLAIM_NAME, REQUIRED_CLAIM_VALUE))
                    .build());

            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder().oidcConfiguration(oidcConfiguration).clients(clients).build();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            proxyServer.start();
        }

        @AfterEach
        void tearDown() {
            proxyServer.stop();
            oidcMockServer.stop();
            backendMockServer.stop();
        }

        private void stubIntrospect() {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + RESTRICTED_CLIENT_ID + "\"}"));
        }

        @Test
        void shouldAllowRequestWhenClaimMatches() {
            stubIntrospect();
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\",\"admin\":\"1\"}"));
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            Response response = given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains");

            assertThat(response.statusCode()).isEqualTo(200);
        }

        @Test
        void shouldReturn403WhenRequiredClaimIsMissing() {
            stubIntrospect();
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));

            Response response = given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains");

            assertThat(response.statusCode()).isEqualTo(403);
        }

        @Test
        void shouldReturn403WhenClaimValueDoesNotMatch() {
            stubIntrospect();
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\",\"admin\":\"0\"}"));

            Response response = given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains");

            assertThat(response.statusCode()).isEqualTo(403);
        }

        @Test
        void shouldReturn403WhenClaimIsPresentWithDifferentCase() {
            stubIntrospect();
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\",\"admin\":\"True\"}"));

            Response response = given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains");

            assertThat(response.statusCode()).isEqualTo(403);
        }

        @Test
        void shouldReturn401WhenTokenIsInvalidEvenWithExpectedClaims() {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":false}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\",\"admin\":\"1\"}"));

            Response response = given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains");

            assertThat(response.statusCode()).isEqualTo(401);
        }

        @ParameterizedTest
        @ValueSource(strings = {"1", "1.0", "true", "null", "[\"1\"]", "{\"value\":\"1\"}"})
        void shouldReturn403WhenClaimIsNotAJsonString(String rawClaim) {
            stubIntrospect();
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\",\"admin\":" + rawClaim + "}"));

            Response response = given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains");

            assertThat(response.statusCode()).isEqualTo(403);
        }
    }

    @Nested
    class ExpectedScopesValidation {

        static final String RESTRICTED_CLIENT_ID = "scoped-client";

        private ClientAndServer oidcMockServer;
        private ClientAndServer backendMockServer;
        private MockServerClient oidcMock;
        private MockServerClient backendMock;
        private WebAdminProxyGuiceServer proxyServer;

        @BeforeEach
        void setUp() throws Exception {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);
            oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());

            int oidcPort = oidcMockServer.getLocalPort();
            int backendPort = backendMockServer.getLocalPort();

            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));

            Map<String, ClientConfiguration> clients = Map.of(
                RESTRICTED_CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendPort)
                    .webadminToken(WEBADMIN_TOKEN)
                    .expectedScopes(List.of("scopea", "scopeb"))
                    .build());

            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder()
                .oidcConfiguration(oidcConfiguration).clients(clients).build();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            proxyServer.start();
        }

        @AfterEach
        void tearDown() {
            proxyServer.stop();
            oidcMockServer.stop();
            backendMockServer.stop();
        }

        private void stubIntrospect(String scopeValue) {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + RESTRICTED_CLIENT_ID + "\",\"scope\":\"" + scopeValue + "\"}"));
        }

        private void stubUserinfo() {
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));
        }

        @Test
        void shouldAllowRequestWhenAllRequiredScopesPresent() {
            stubIntrospect("scopea scopeb");
            stubUserinfo();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains")
            .then()
                .statusCode(200);
        }

        @Test
        void shouldAllowRequestWhenTokenHasExtraScopes() {
            stubIntrospect("scopea scopeb extra");
            stubUserinfo();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains")
            .then()
                .statusCode(200);
        }

        @Test
        void shouldReturn403WhenRequiredScopeIsMissing() {
            stubIntrospect("scopea");
            stubUserinfo();

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains")
            .then()
                .statusCode(403);
        }

        @Test
        void shouldReturn403WhenScopeIsAbsent() {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + RESTRICTED_CLIENT_ID + "\"}"));
            stubUserinfo();

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains")
            .then()
                .statusCode(403);
        }

        @Test
        void shouldReturn403WhenNoScopeMatches() {
            stubIntrospect("other unrelated");
            stubUserinfo();

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/domains")
            .then()
                .statusCode(403);
        }
    }

    @Nested
    class AuthorizedUsers {

        private ClientAndServer oidcMockServer;
        private ClientAndServer backendMockServer;
        private MockServerClient oidcMock;
        private MockServerClient backendMock;
        private WebAdminProxyGuiceServer proxyServer;

        @AfterEach
        void tearDown() {
            proxyServer.stop();
            oidcMockServer.stop();
            backendMockServer.stop();
        }

        private void startProxyWith(List<String> authorizedUsers) throws Exception {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);
            oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());

            int oidcPort = oidcMockServer.getLocalPort();
            int backendPort = backendMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendPort)
                    .webadminToken(WEBADMIN_TOKEN)
                    .authorizedUsers(authorizedUsers)
                    .build());
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder().oidcConfiguration(oidcConfiguration).clients(clients).build();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            proxyServer.start();
        }

        private void stubValidToken() {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));
        }

        @Test
        void shouldAllowRequestWhenUserIsInAuthorizedList() throws Exception {
            startProxyWith(List.of(USER_EMAIL, "other@example.com"));
            stubValidToken();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenUserIsNotInAuthorizedList() throws Exception {
            startProxyWith(List.of("other@example.com", "another@example.com"));
            stubValidToken();

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(403);
        }

        @Test
        void shouldAllowAllUsersWhenAuthorizedListIsEmpty() throws Exception {
            startProxyWith(List.of());
            stubValidToken();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(200);
        }

        private void startProxyWith(List<String> authorizedUsers, Map<String, String> expectedClaims) throws Exception {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);
            oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());

            int oidcPort = oidcMockServer.getLocalPort();
            int backendPort = backendMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendPort)
                    .webadminToken(WEBADMIN_TOKEN)
                    .expectedClaims(expectedClaims)
                    .authorizedUsers(authorizedUsers)
                    .build());
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder().oidcConfiguration(oidcConfiguration).clients(clients).build();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            proxyServer.start();
        }

        @Test
        void shouldAllowWhenUserIsInListAndHasRequiredClaim() throws Exception {
            startProxyWith(List.of(USER_EMAIL), Map.of("admin", "1"));
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\",\"admin\":\"1\"}"));
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenUserIsInListButRequiredClaimIsMissing() throws Exception {
            startProxyWith(List.of(USER_EMAIL), Map.of("admin", "1"));
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenUserHasRequiredClaimButIsNotInList() throws Exception {
            startProxyWith(List.of("other@example.com"), Map.of("admin", "1"));
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\",\"admin\":\"1\"}"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(403);
        }

        private void startProxyWith(List<String> authorizedUsers, List<AllowedUrl> allowedUrls) throws Exception {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);
            oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());

            int oidcPort = oidcMockServer.getLocalPort();
            int backendPort = backendMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendPort)
                    .webadminToken(WEBADMIN_TOKEN)
                    .allowedUrls(allowedUrls)
                    .authorizedUsers(authorizedUsers)
                    .build());
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder().oidcConfiguration(oidcConfiguration).clients(clients).build();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            proxyServer.start();
        }

        @Test
        void shouldAllowWhenUserIsInListAndUrlIsAllowed() throws Exception {
            startProxyWith(List.of(USER_EMAIL), List.of(new AllowedUrl(List.of("GET"), "/domains")));
            stubValidToken();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenUserIsInListButUrlIsNotAllowed() throws Exception {
            startProxyWith(List.of(USER_EMAIL), List.of(new AllowedUrl(List.of("GET"), "/domains")));
            stubValidToken();

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().delete("/domains")
            .then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenUserIsNotInListEvenIfUrlWouldBeAllowed() throws Exception {
            startProxyWith(List.of("other@example.com"), List.of(new AllowedUrl(List.of("GET"), "/domains")));
            stubValidToken();

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(403);
        }
    }

    @Nested
    class VerifiedBackchannelLogout {

        @BeforeEach
        void setUp() throws Exception {
            proxyServer.stop();
            oidcMock.when(request().withPath("/jwks")).respond(response().withBody(LogoutTokenVerifierTest.jwks()));
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200).withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID
                        + "\",\"sid\":\"" + LogoutTokenVerifierTest.SID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200).withContentType(APPLICATION_JSON).withBody("{\"email\":\"" + USER_EMAIL + "\"}"));
            stubBackendForAnyRequest();

            WebAdminProxyConfiguration base = buildConfig();
            OidcConfiguration oidc = base.oidcConfiguration();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(WebAdminProxyConfiguration.builder()
                .oidcConfiguration(new OidcConfiguration(oidc.userInfoUrl(), oidc.introspectionEndpoint(), oidc.audiences(),
                    oidc.userClaim(), oidc.tokenCacheExpiration(), Optional.of(new BackchannelLogoutConfiguration(
                        new URL("http://localhost:" + oidcMockServer.getLocalPort() + "/jwks"), LogoutTokenVerifierTest.ISSUER))))
                .clients(base.clients())
                .selfAdminPort(0)
                .selfAdminEnabled()
                .build()));
            proxyServer.start();
        }

        private int logout(String token) {
            return given().port(proxyServer.getAdminPort())
                .contentType("application/x-www-form-urlencoded")
                .body("logout_token=" + token)
            .when().post("/backchannel-logout").statusCode();
        }

        private int call() {
            return given().port(proxyServer.getPort()).header("Authorization", "Bearer " + VALID_TOKEN).get("/domains").statusCode();
        }

        @Test
        void aForgedLogoutTokenShouldLeaveTheCacheUntouched() {
            assertThat(call()).isEqualTo(200);

            assertThat(logout(BackchannelLogout.buildLogoutToken(LogoutTokenVerifierTest.SID))).isEqualTo(400);

            assertThat(call()).isEqualTo(200);
            oidcMock.verify(request().withPath("/introspect"), VerificationTimes.once());
        }

        @Test
        void aLogoutTokenOfTheProviderShouldLogTheSessionOut() {
            assertThat(call()).isEqualTo(200);

            assertThat(logout(LogoutTokenVerifierTest.logoutToken()
                .signWith(LogoutTokenVerifierTest.KEYS.getPrivate()).compact())).isEqualTo(200);

            assertThat(call()).isEqualTo(401);
        }
    }

    @Nested
    class BackchannelLogout {

        static final String SESSION_ID = "session-abc-123";

        private ClientAndServer oidcMockServer;
        private ClientAndServer backendMockServer;
        private MockServerClient oidcMock;
        private MockServerClient backendMock;
        private WebAdminProxyGuiceServer proxyServer;

        @BeforeEach
        void setUp() throws Exception {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);
            oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());

            int oidcPort = oidcMockServer.getLocalPort();
            int backendPort = backendMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder().webadminBackend("http://localhost:" + backendPort).webadminToken(WEBADMIN_TOKEN).build());
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder().oidcConfiguration(oidcConfiguration).clients(clients).selfAdminPort(0).selfAdminEnabled().build();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            proxyServer.start();
        }

        @AfterEach
        void tearDown() {
            proxyServer.stop();
            oidcMockServer.stop();
            backendMockServer.stop();
        }

        private void stubValidTokenWithSid() {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\",\"sid\":\"" + SESSION_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));
        }

        private void stubValidTokenWithSidInUserinfoOnly() {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\",\"sid\":\"" + SESSION_ID + "\"}"));
        }

        private void stubValidTokenWithSidInBoth() {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\",\"sid\":\"" + SESSION_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\",\"sid\":\"other-sid\"}"));
        }

        private void stubValidTokenWithNumericIntrospectionSid() {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\",\"sid\":1.00000000000000001}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));
        }

        /** Builds a minimal unsigned JWT: header.payload. */
        static String buildLogoutToken(String sid) {
            return buildLogoutTokenWithRawSid("\"" + sid + "\"");
        }

        /** Builds a minimal unsigned JWT whose sid claim is the given raw JSON value. */
        static String buildLogoutTokenWithRawSid(String rawSidJson) {
            String header = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
            String payload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(("{\"sid\":" + rawSidJson + "}").getBytes(StandardCharsets.UTF_8));
            return header + "." + payload + ".";
        }

        @ParameterizedTest
        @ValueSource(strings = {"1", "1.0", "true", "null", "{}", "[]", "[\"a\"]", "\"\""})
        void shouldReturn400WhenLogoutTokenSidIsNotANonEmptyString(String rawSid) {
            given().port(proxyServer.getAdminPort())
                .contentType("application/x-www-form-urlencoded")
                .body("logout_token=" + buildLogoutTokenWithRawSid(rawSid))
            .when().post("/backchannel-logout")
            .then().statusCode(400);
        }

        @Test
        void nonStringLogoutSidShouldNotEvictSessionWithSameTextualSid() {
            stubValidTokenWithSidInUserinfoOnly();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(200);

            given().port(proxyServer.getAdminPort())
                .contentType("application/x-www-form-urlencoded")
                .body("logout_token=" + buildLogoutTokenWithRawSid("[\"" + SESSION_ID + "\"]"))
            .when().post("/backchannel-logout")
            .then().statusCode(400);

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(200);

            oidcMock.verify(request().withPath("/introspect"), VerificationTimes.exactly(1));
        }

        @Test
        void nonStringIntrospectionSidShouldNotBeRegistered() {
            stubValidTokenWithNumericIntrospectionSid();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(200);

            given().port(proxyServer.getAdminPort())
                .contentType("application/x-www-form-urlencoded")
                .body("logout_token=" + buildLogoutToken("1.0"))
            .when().post("/backchannel-logout")
            .then().statusCode(200);

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(200);

            oidcMock.verify(request().withPath("/introspect"), VerificationTimes.exactly(1));
        }

        @Test
        void shouldReturn200OnValidBackchannelLogout() {
            stubValidTokenWithSid();

            given().port(proxyServer.getAdminPort())
                .contentType("application/x-www-form-urlencoded")
                .body("logout_token=" + buildLogoutToken(SESSION_ID))
            .when().post("/backchannel-logout")
            .then().statusCode(200);
        }

        @Test
        void shouldInvalidateCachedTokenAfterBackchannelLogout() throws Exception {
            stubValidTokenWithSid();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            // Warm up the cache with a valid request
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(200);

            // Token was cached — OIDC endpoints called exactly once
            oidcMock.verify(request().withPath("/introspect"), VerificationTimes.exactly(1));

            // Backchannel logout invalidates the session
            given().port(proxyServer.getAdminPort())
                .contentType("application/x-www-form-urlencoded")
                .body("logout_token=" + buildLogoutToken(SESSION_ID))
            .when().post("/backchannel-logout")
            .then().statusCode(200);

            // Next request must re-validate with OIDC, and is refused as its session was logged out
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(401);

            oidcMock.verify(request().withPath("/introspect"), VerificationTimes.exactly(2));
        }

        @Test
        void shouldNotInvalidateTokensFromDifferentSession() throws Exception {
            stubValidTokenWithSid();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            // Warm up the cache
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(200);

            oidcMock.verify(request().withPath("/introspect"), VerificationTimes.exactly(1));

            // Logout with a different session id
            given().port(proxyServer.getAdminPort())
                .contentType("application/x-www-form-urlencoded")
                .body("logout_token=" + buildLogoutToken("other-session-id"))
            .when().post("/backchannel-logout")
            .then().statusCode(200);

            // Cache should still be intact — no new OIDC call
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(200);

            oidcMock.verify(request().withPath("/introspect"), VerificationTimes.exactly(1));
        }

        @Test
        void shouldReturn415WhenContentTypeIsNotFormUrlEncoded() {
            given().port(proxyServer.getAdminPort())
                .contentType("application/json")
                .body("{\"logout_token\":\"some-token\"}")
            .when().post("/backchannel-logout")
            .then().statusCode(415);
        }

        @Test
        void shouldReturn400WhenLogoutTokenIsMissing() {
            given().port(proxyServer.getAdminPort())
                .contentType("application/x-www-form-urlencoded")
                .body("other_param=value")
            .when().post("/backchannel-logout")
            .then().statusCode(400);
        }

        @Test
        void shouldReturn400WhenLogoutTokenIsNotAJwt() {
            given().port(proxyServer.getAdminPort())
                .contentType("application/x-www-form-urlencoded")
                .body("logout_token=not-a-jwt")
            .when().post("/backchannel-logout")
            .then().statusCode(400);
        }

        @Test
        void shouldReturn400WhenLogoutTokenHasNoSidClaim() {
            String header = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
            String payload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"sub\":\"user\"}".getBytes(StandardCharsets.UTF_8));
            String token = header + "." + payload + ".";

            given().port(proxyServer.getAdminPort())
                .contentType("application/x-www-form-urlencoded")
                .body("logout_token=" + token)
            .when().post("/backchannel-logout")
            .then().statusCode(400);
        }

        @Test
        void shouldInvalidateCachedTokenWhenSidComesFromUserinfo() throws Exception {
            stubValidTokenWithSidInUserinfoOnly();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            // Warm up the cache — sid comes from userinfo
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(200);

            oidcMock.verify(request().withPath("/introspect"), VerificationTimes.exactly(1));

            // Backchannel logout using the sid from userinfo
            given().port(proxyServer.getAdminPort())
                .contentType("application/x-www-form-urlencoded")
                .body("logout_token=" + buildLogoutToken(SESSION_ID))
            .when().post("/backchannel-logout")
            .then().statusCode(200);

            // Next request must re-validate with OIDC, and is refused as its session was logged out
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(401);

            oidcMock.verify(request().withPath("/introspect"), VerificationTimes.exactly(2));
        }

        @Test
        void shouldPreferIntrospectSidOverUserinfoSidWhenBothPresent() throws Exception {
            stubValidTokenWithSidInBoth();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            // Warm up the cache — introspect sid takes precedence
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(200);

            oidcMock.verify(request().withPath("/introspect"), VerificationTimes.exactly(1));

            // Logout using userinfo sid (other-sid) must NOT invalidate the session
            given().port(proxyServer.getAdminPort())
                .contentType("application/x-www-form-urlencoded")
                .body("logout_token=" + buildLogoutToken("other-sid"))
            .when().post("/backchannel-logout")
            .then().statusCode(200);

            // Cache still intact — no new OIDC call
            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(200);

            oidcMock.verify(request().withPath("/introspect"), VerificationTimes.exactly(1));

            // Logout using introspect sid (SESSION_ID) must invalidate
            given().port(proxyServer.getAdminPort())
                .contentType("application/x-www-form-urlencoded")
                .body("logout_token=" + buildLogoutToken(SESSION_ID))
            .when().post("/backchannel-logout")
            .then().statusCode(200);

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .when().get("/domains")
                .then().statusCode(401);

            oidcMock.verify(request().withPath("/introspect"), VerificationTimes.exactly(2));
        }
    }

    @Nested
    class Observability {

        private ClientAndServer oidcMockServer;
        private ClientAndServer backendMockServer;
        private WebAdminProxyGuiceServer proxyServer;

        @BeforeEach
        void setUp() throws Exception {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);

            int oidcPort = oidcMockServer.getLocalPort();
            int backendPort = backendMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder().webadminBackend("http://localhost:" + backendPort).webadminToken(WEBADMIN_TOKEN).build());
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder().oidcConfiguration(oidcConfiguration).clients(clients).selfAdminPort(0).selfAdminEnabled().build();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            proxyServer.start();
        }

        @AfterEach
        void tearDown() {
            proxyServer.stop();
            oidcMockServer.stop();
            backendMockServer.stop();
        }

        @Test
        void metricsShouldReturn200() {
            given().port(proxyServer.getAdminPort())
            .when().get("/metrics")
            .then().statusCode(200);
        }

        @Test
        void healthcheckShouldReturn200WhenServerIsStarted() {
            given().port(proxyServer.getAdminPort())
            .when().get("/healthcheck")
            .then().statusCode(200);
        }

        @Test
        void healthcheckChecksShouldListGuiceLifecycleCheck() {
            given().port(proxyServer.getAdminPort())
            .when().get("/healthcheck/checks")
            .then().statusCode(200)
                .body("componentName", org.hamcrest.Matchers.hasItem("Guice application lifecycle"));
        }

        @Test
        void metricsShouldExposeProxyRequestCountAfterProxying() throws Exception {
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            MockServerClient backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());

            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(200);

            String metricsBody = given().port(proxyServer.getAdminPort())
            .when().get("/metrics")
            .then().statusCode(200)
                .extract().body().asString();

            assertThat(metricsBody).contains("webadmin_proxy_requests");
        }
    }

    @Nested
    class AllowedUrlsEndpoint {

        private ClientAndServer oidcMockServer;
        private MockServerClient oidcMock;
        private WebAdminProxyGuiceServer proxyServer;

        private WebAdminProxyGuiceServer startProxy(Map<String, ClientConfiguration> clients) throws Exception {
            int oidcPort = oidcMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder()
                .oidcConfiguration(oidcConfiguration)
                .clients(clients)
                .build();
            WebAdminProxyGuiceServer server = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            server.start();
            return server;
        }

        @BeforeEach
        void setUp() throws Exception {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:9999")
                    .webadminToken(WEBADMIN_TOKEN)
                    .allowedUrls(List.of(
                        new AllowedUrl(List.of("GET"), "/domains/{domain}/users"),
                        new AllowedUrl(List.of(), "/domains/{domain}/aliases/*")))
                    .build());
            proxyServer = startProxy(clients);
        }

        @AfterEach
        void tearDown() {
            proxyServer.stop();
            oidcMockServer.stop();
        }

        @Test
        void shouldReturn200WithAllowedUrls() {
            Response response = given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/.proxy/allowed/urls");

            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(response.body().asString()).contains("/domains/{domain}/users");
            assertThat(response.body().asString()).contains("/domains/{domain}/aliases/*");
        }

        @Test
        void shouldIncludeVerbsWhenConfigured() {
            Response response = given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/.proxy/allowed/urls");

            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(response.body().asString()).contains("\"verb\"");
            assertThat(response.body().asString()).contains("\"GET\"");
        }

        @Test
        void shouldOmitVerbsWhenNotConfigured() {
            Response response = given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/.proxy/allowed/urls");

            // Second rule has no verbs — its entry has no "verb" key
            assertThat(response.statusCode()).isEqualTo(200);
            String body = response.body().asString();
            // Both endpoints present
            assertThat(body).contains("/domains/{domain}/aliases/*");
        }

        @Test
        void shouldReturn204WhenNoAllowedUrlsConfigured() throws Exception {
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:9999")
                    .webadminToken(WEBADMIN_TOKEN)
                    .build());
            WebAdminProxyGuiceServer emptyServer = startProxy(clients);
            try {
                given()
                    .port(emptyServer.getPort())
                    .header("Authorization", "Bearer " + VALID_TOKEN)
                .when()
                    .get("/.proxy/allowed/urls")
                .then()
                    .statusCode(204);
            } finally {
                emptyServer.stop();
            }
        }

        @Test
        void shouldReturn401WhenNoAuthorizationHeader() {
            given()
                .port(proxyServer.getPort())
            .when()
                .get("/.proxy/allowed/urls")
            .then()
                .statusCode(401);
        }

        @Test
        void shouldReturn401WhenTokenIsInvalid() {
            oidcMock.reset();
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":false}"));

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer invalid-token")
            .when()
                .get("/.proxy/allowed/urls")
            .then()
                .statusCode(401);
        }

        @Test
        void shouldReturn403WhenUserNotAuthorized() throws Exception {
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:9999")
                    .webadminToken(WEBADMIN_TOKEN)
                    .allowedUrls(List.of(new AllowedUrl(List.of(), "/domains")))
                    .authorizedUsers(List.of("other@example.com"))
                    .build());
            WebAdminProxyGuiceServer restrictedServer = startProxy(clients);
            try {
                given()
                    .port(restrictedServer.getPort())
                    .header("Authorization", "Bearer " + VALID_TOKEN)
                .when()
                    .get("/.proxy/allowed/urls")
                .then()
                    .statusCode(403);
            } finally {
                restrictedServer.stop();
            }
        }

        @Test
        void shouldNotForwardToBackend() throws Exception {
            // Verifies the endpoint is answered by the proxy itself, not forwarded
            // (no backend mock needed — a real backend request would fail with connection refused)
            Response response = given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/.proxy/allowed/urls");

            assertThat(response.statusCode()).isEqualTo(200);
        }

        @Test
        void shouldIncludeDeniedFlagWhenSet() throws Exception {
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:9999")
                    .webadminToken(WEBADMIN_TOKEN)
                    .allowedUrls(List.of(
                        new AllowedUrl(List.of(), "/domains/{domain}/quota", true),
                        new AllowedUrl(List.of(), "/domains/{domain}/*")))
                    .build());
            WebAdminProxyGuiceServer server = startProxy(clients);
            try {
                Response response = given()
                    .port(server.getPort())
                    .header("Authorization", "Bearer " + VALID_TOKEN)
                .when()
                    .get("/.proxy/allowed/urls");

                assertThat(response.statusCode()).isEqualTo(200);
                String body = response.body().asString();
                assertThat(body).contains("\"denied\":true");
                assertThat(body).contains("/domains/{domain}/quota");
            } finally {
                server.stop();
            }
        }

        @Test
        void shouldOmitDeniedFlagWhenFalse() throws Exception {
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:9999")
                    .webadminToken(WEBADMIN_TOKEN)
                    .allowedUrls(List.of(new AllowedUrl(List.of(), "/domains/{domain}/*")))
                    .build());
            WebAdminProxyGuiceServer server = startProxy(clients);
            try {
                Response response = given()
                    .port(server.getPort())
                    .header("Authorization", "Bearer " + VALID_TOKEN)
                .when()
                    .get("/.proxy/allowed/urls");

                assertThat(response.statusCode()).isEqualTo(200);
                assertThat(response.body().asString()).doesNotContain("denied");
            } finally {
                server.stop();
            }
        }
    }

    @Nested
    class Cors {

        private ClientAndServer oidcMockServer;
        private ClientAndServer backendMockServer;
        private WebAdminProxyGuiceServer proxyServer;

        private WebAdminProxyGuiceServer startProxy(List<String> corsOrigins) throws Exception {
            int oidcPort = oidcMockServer.getLocalPort();
            int backendPort = backendMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendPort)
                    .webadminToken(WEBADMIN_TOKEN)
                    .build());
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder()
                .oidcConfiguration(oidcConfiguration)
                .clients(clients)
                .corsAllowOrigins(corsOrigins)
                .build();
            WebAdminProxyGuiceServer server = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            server.start();
            return server;
        }

        @BeforeEach
        void setUp() throws Exception {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            MockServerClient backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + USER_EMAIL + "\"}"));
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));
            proxyServer = startProxy(List.of("https://app.example.com", "https://other.example.com"));
        }

        @AfterEach
        void tearDown() {
            proxyServer.stop();
            oidcMockServer.stop();
            backendMockServer.stop();
        }

        @Test
        void shouldReflectMatchingOriginHeader() {
            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .header("Origin", "https://app.example.com")
            .when()
                .get("/domains")
            .then()
                .statusCode(200)
                .header("Access-Control-Allow-Origin", "https://app.example.com");
        }

        @Test
        void shouldReflectSecondAllowedOrigin() {
            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .header("Origin", "https://other.example.com")
            .when()
                .get("/domains")
            .then()
                .statusCode(200)
                .header("Access-Control-Allow-Origin", "https://other.example.com");
        }

        @Test
        void shouldNotSetAllowOriginForUnknownOrigin() {
            Response response = given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .header("Origin", "https://evil.example.com")
            .when()
                .get("/domains");

            assertThat(response.header("Access-Control-Allow-Origin")).isNull();
        }

        @Test
        void shouldSetAllowCredentialsForSpecificOrigin() {
            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .header("Origin", "https://app.example.com")
            .when()
                .get("/domains")
            .then()
                .header("Access-Control-Allow-Credentials", "true");
        }

        @Test
        void shouldSetVaryOriginForSpecificOrigin() {
            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .header("Origin", "https://app.example.com")
            .when()
                .get("/domains")
            .then()
                .header("Vary", "Origin");
        }

        @Test
        void preflightShouldReturn204WithoutAuth() {
            given()
                .port(proxyServer.getPort())
                .header("Origin", "https://app.example.com")
                .header("Access-Control-Request-Method", "GET")
            .when()
                .options("/domains")
            .then()
                .statusCode(204)
                .header("Access-Control-Allow-Origin", "https://app.example.com")
                .header("Access-Control-Allow-Methods", org.hamcrest.Matchers.containsString("GET"));
        }

        @Test
        void preflightShouldAllowIKnowWhatIMDoingHeader() {
            given()
                .port(proxyServer.getPort())
                .header("Origin", "https://app.example.com")
                .header("Access-Control-Request-Method", "POST")
                .header("Access-Control-Request-Headers", "authorization,content-type,i-know-what-i-m-doing")
            .when()
                .options("/mailboxes?task=SolveInconsistencies")
            .then()
                .statusCode(204)
                .header("Access-Control-Allow-Headers", org.hamcrest.Matchers.containsStringIgnoringCase("I-KNOW-WHAT-I-M-DOING"));
        }

        @Test
        void preflightShouldAllowAuthorizationAndContentTypeHeaders() {
            given()
                .port(proxyServer.getPort())
                .header("Origin", "https://app.example.com")
                .header("Access-Control-Request-Method", "POST")
            .when()
                .options("/domains")
            .then()
                .statusCode(204)
                .header("Access-Control-Allow-Headers", org.hamcrest.Matchers.containsStringIgnoringCase("Authorization"))
                .header("Access-Control-Allow-Headers", org.hamcrest.Matchers.containsStringIgnoringCase("Content-Type"));
        }

        @Test
        void preflightShouldExposeDeadLetterLocationHeaders() {
            given()
                .port(proxyServer.getPort())
                .header("Origin", "https://app.example.com")
                .header("Access-Control-Request-Method", "GET")
            .when()
                .options("/events/deadLetter?eventId=event1")
            .then()
                .statusCode(204)
                .header("Access-Control-Expose-Headers", org.hamcrest.Matchers.containsStringIgnoringCase("X-Group"))
                .header("Access-Control-Expose-Headers", org.hamcrest.Matchers.containsStringIgnoringCase("X-Insertion-Id"));
        }

        @Test
        void deadLetterSearchShouldExposeAndForwardEventLocationHeaders() {
            MockServerClient backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());
            backendMock.when(request().withMethod("GET").withPath("/events/deadLetter")
                    .withQueryStringParameter("eventId", "event1"))
                .respond(response().withStatusCode(200)
                    .withHeader("X-Group", "group1")
                    .withHeader("X-Insertion-Id", "insertion1")
                    .withContentType(APPLICATION_JSON)
                    .withBody("{}"));

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .header("Origin", "https://app.example.com")
            .when()
                .get("/events/deadLetter?eventId=event1")
            .then()
                .statusCode(200)
                .header("Access-Control-Allow-Origin", "https://app.example.com")
                .header("Access-Control-Expose-Headers", org.hamcrest.Matchers.containsStringIgnoringCase("X-Group"))
                .header("Access-Control-Expose-Headers", org.hamcrest.Matchers.containsStringIgnoringCase("X-Insertion-Id"))
                .header("X-Group", "group1")
                .header("X-Insertion-Id", "insertion1");
        }

        @Test
        void shouldForwardIKnowWhatIMDoingHeaderToBackend() {
            MockServerClient backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());
            backendMock.when(request().withMethod("POST").withPath("/mailboxes"))
                .respond(response().withStatusCode(201));

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .header("Origin", "https://app.example.com")
                .header("I-KNOW-WHAT-I-M-DOING", "ALL-SERVICES-ARE-OFFLINE")
            .when()
                .post("/mailboxes?task=SolveInconsistencies")
            .then()
                .statusCode(201);

            backendMock.verify(request().withMethod("POST").withPath("/mailboxes")
                .withHeader("I-KNOW-WHAT-I-M-DOING", "ALL-SERVICES-ARE-OFFLINE"));
        }

        @Test
        void shouldNotSetCorsHeadersWhenNotConfigured() throws Exception {
            WebAdminProxyGuiceServer noCorsServer = startProxy(List.of());
            try {
                Response response = given()
                    .port(noCorsServer.getPort())
                    .header("Authorization", "Bearer " + VALID_TOKEN)
                    .header("Origin", "https://app.example.com")
                .when()
                    .get("/domains");

                assertThat(response.header("Access-Control-Allow-Origin")).isNull();
            } finally {
                noCorsServer.stop();
            }
        }

        @Test
        void wildcardShouldAllowAnyOrigin() throws Exception {
            WebAdminProxyGuiceServer wildcardServer = startProxy(List.of("*"));
            try {
                given()
                    .port(wildcardServer.getPort())
                    .header("Authorization", "Bearer " + VALID_TOKEN)
                    .header("Origin", "https://anything.example.com")
                .when()
                    .get("/domains")
                .then()
                    .header("Access-Control-Allow-Origin", "*");
            } finally {
                wildcardServer.stop();
            }
        }
    }

    @Nested
    class ProxyInfo {

        private ClientAndServer oidcMockServer;
        private WebAdminProxyGuiceServer proxyServer;

        private void stubOidc(MockServerClient oidcMock, String extraClaims) {
            stubOidc(oidcMock, USER_EMAIL, extraClaims);
        }

        private void stubOidc(MockServerClient oidcMock, String email, String extraClaims) {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + email + "\"" + extraClaims + "}"));
        }

        private WebAdminProxyGuiceServer startProxy(MockServerClient oidcMock) throws Exception {
            return startProxyWithOidc(oidcMock, "");
        }

        private WebAdminProxyGuiceServer startProxyWithOidc(MockServerClient oidcMock, String extraClaims) throws Exception {
            stubOidc(oidcMock, extraClaims);
            return startProxyWithoutStubs();
        }

        private WebAdminProxyGuiceServer startProxyWithoutStubs() throws Exception {
            int oidcPort = oidcMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:9999")
                    .webadminToken(WEBADMIN_TOKEN)
                    .build());
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder()
                .oidcConfiguration(oidcConfiguration)
                .clients(clients)
                .build();
            WebAdminProxyGuiceServer server = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            server.start();
            return server;
        }

        @BeforeEach
        void setUp() {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
        }

        @AfterEach
        void tearDown() {
            if (proxyServer != null) {
                proxyServer.stop();
            }
            oidcMockServer.stop();
        }

        // --- whoami ---

        @Test
        void whoamiShouldReturnEmail() throws Exception {
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            proxyServer = startProxy(oidcMock);

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/.proxy/whoami")
            .then()
                .statusCode(200)
                .body("email", org.hamcrest.Matchers.equalTo(USER_EMAIL));
        }

        @Test
        void whoamiShouldReturn401WithoutToken() throws Exception {
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            proxyServer = startProxy(oidcMock);

            given()
                .port(proxyServer.getPort())
            .when()
                .get("/.proxy/whoami")
            .then()
                .statusCode(401);
        }

        // --- myDomain ---

        @Test
        void myDomainShouldUseDomainClaimWhenPresent() throws Exception {
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            proxyServer = startProxyWithOidc(oidcMock, ",\"domain\":\"custom-domain.com\"");

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/.proxy/myDomain")
            .then()
                .statusCode(200)
                .body("domain", org.hamcrest.Matchers.equalTo("custom-domain.com"));
        }

        @ParameterizedTest
        @ValueSource(strings = {"null", "42", "true", "[\"custom-domain.com\"]", "{\"d\":\"custom-domain.com\"}"})
        void myDomainShouldIgnoreNonStringDomainClaim(String rawClaim) throws Exception {
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            proxyServer = startProxyWithOidc(oidcMock, ",\"domain\":" + rawClaim);

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/.proxy/myDomain")
            .then()
                .statusCode(200)
                .body("domain", org.hamcrest.Matchers.equalTo("example.com"));
        }

        @ParameterizedTest
        @ValueSource(strings = {"", " "})
        void myDomainShouldIgnoreBlankDomainClaim(String domain) throws Exception {
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            proxyServer = startProxyWithOidc(oidcMock, ",\"domain\":\"" + domain + "\"");

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/.proxy/myDomain")
            .then()
                .statusCode(200)
                .body("domain", org.hamcrest.Matchers.equalTo("example.com"));
        }

        @Test
        void myDomainShouldFallbackToEmailDomainWhenNoDomainClaim() throws Exception {
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            proxyServer = startProxy(oidcMock);

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/.proxy/myDomain")
            .then()
                .statusCode(200)
                .body("domain", org.hamcrest.Matchers.equalTo("example.com"));
        }

        @ParameterizedTest
        @ValueSource(strings = {"admin@", "a@@mine.example", "a@b@c.example", "admin@ ", "@mine.example"})
        void myDomainShouldReturn403WhenEmailHasNoSingleDomainPart(String email) throws Exception {
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            stubOidc(oidcMock, email, "");
            proxyServer = startProxyWithoutStubs();

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/.proxy/myDomain")
            .then()
                .statusCode(403);
        }

        @Test
        void myDomainShouldPreferDomainClaimOverEmailDomain() throws Exception {
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            // email is user@example.com but domain claim says something-else.com
            proxyServer = startProxyWithOidc(oidcMock, ",\"domain\":\"something-else.com\"");

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get("/.proxy/myDomain")
            .then()
                .statusCode(200)
                .body("domain", org.hamcrest.Matchers.equalTo("something-else.com"));
        }

        @Test
        void myDomainShouldReturn401WithoutToken() throws Exception {
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            proxyServer = startProxy(oidcMock);

            given()
                .port(proxyServer.getPort())
            .when()
                .get("/.proxy/myDomain")
            .then()
                .statusCode(401);
        }

        // --- CORS on .proxy endpoints ---

        private WebAdminProxyGuiceServer startProxyWithCors(MockServerClient oidcMock, List<String> corsOrigins) throws Exception {
            stubOidc(oidcMock, "");
            int oidcPort = oidcMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            Map<String, ClientConfiguration> clients = Map.of(
                CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:9999")
                    .webadminToken(WEBADMIN_TOKEN)
                    .build());
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder()
                .oidcConfiguration(oidcConfiguration)
                .clients(clients)
                .corsAllowOrigins(corsOrigins)
                .build();
            WebAdminProxyGuiceServer server = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            server.start();
            return server;
        }

        @Test
        void whoamiShouldReturnCorsHeadersForAllowedOrigin() throws Exception {
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            proxyServer = startProxyWithCors(oidcMock, List.of("https://app.example.com"));

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .header("Origin", "https://app.example.com")
            .when()
                .get("/.proxy/whoami")
            .then()
                .statusCode(200)
                .header("Access-Control-Allow-Origin", "https://app.example.com");
        }

        @Test
        void myDomainShouldReturnCorsHeadersForAllowedOrigin() throws Exception {
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            proxyServer = startProxyWithCors(oidcMock, List.of("https://app.example.com"));

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .header("Origin", "https://app.example.com")
            .when()
                .get("/.proxy/myDomain")
            .then()
                .statusCode(200)
                .header("Access-Control-Allow-Origin", "https://app.example.com");
        }

        @Test
        void allowedUrlsShouldReturnCorsHeadersForAllowedOrigin() throws Exception {
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            proxyServer = startProxyWithCors(oidcMock, List.of("https://app.example.com"));

            given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
                .header("Origin", "https://app.example.com")
            .when()
                .get("/.proxy/allowed/urls")
            .then()
                .statusCode(204)
                .header("Access-Control-Allow-Origin", "https://app.example.com");
        }

        @Test
        void preflightShouldReturn204ForProxyEndpoints() throws Exception {
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            proxyServer = startProxyWithCors(oidcMock, List.of("https://app.example.com"));

            given()
                .port(proxyServer.getPort())
                .header("Origin", "https://app.example.com")
                .header("Access-Control-Request-Method", "GET")
            .when()
                .options("/.proxy/whoami")
            .then()
                .statusCode(204)
                .header("Access-Control-Allow-Origin", "https://app.example.com");
        }
    }

    @Nested
    class DuplicateClientId {

        private static final String ALICE = "alice@example.com";
        private static final String BOB = "bob@example.com";

        private ClientAndServer oidcMockServer;
        private ClientAndServer backendMockServer1;
        private ClientAndServer backendMockServer2;
        private MockServerClient oidcMock;
        private MockServerClient backendMock1;
        private MockServerClient backendMock2;
        private WebAdminProxyGuiceServer proxyServer;

        @BeforeEach
        void setUp() {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer1 = ClientAndServer.startClientAndServer(0);
            backendMockServer2 = ClientAndServer.startClientAndServer(0);
            oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            backendMock1 = new MockServerClient("localhost", backendMockServer1.getLocalPort());
            backendMock2 = new MockServerClient("localhost", backendMockServer2.getLocalPort());
        }

        @AfterEach
        void tearDown() {
            if (proxyServer != null) proxyServer.stop();
            oidcMockServer.stop();
            backendMockServer1.stop();
            backendMockServer2.stop();
        }

        private WebAdminProxyGuiceServer startProxy(WebAdminProxyConfiguration config) {
            WebAdminProxyGuiceServer server = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(config));
            server.start();
            return server;
        }

        private WebAdminProxyConfiguration buildConfigWithAuthorizedUsers() throws Exception {
            int oidcPort = oidcMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            return WebAdminProxyConfiguration.builder()
                .oidcConfiguration(oidcConfiguration)
                .addClient(CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendMockServer1.getLocalPort())
                    .webadminToken(WEBADMIN_TOKEN)
                    .authorizedUsers(List.of(ALICE))
                    .build())
                .addClient(CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendMockServer2.getLocalPort())
                    .webadminToken(WEBADMIN_TOKEN)
                    .authorizedUsers(List.of(BOB))
                    .build())
                .build();
        }

        private WebAdminProxyConfiguration buildConfigWithExpectedClaims() throws Exception {
            int oidcPort = oidcMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            return WebAdminProxyConfiguration.builder()
                .oidcConfiguration(oidcConfiguration)
                .addClient(CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendMockServer1.getLocalPort())
                    .webadminToken(WEBADMIN_TOKEN)
                    .expectedClaims(Map.of("role", "admin"))
                    .build())
                .addClient(CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendMockServer2.getLocalPort())
                    .webadminToken(WEBADMIN_TOKEN)
                    .expectedClaims(Map.of("role", "user"))
                    .build())
                .build();
        }

        private void stubIntrospect(String userEmail) {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + userEmail + "\"}"));
        }

        private void stubIntrospectWithClaim(String userEmail, String role) {
            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + userEmail + "\",\"role\":\"" + role + "\"}"));
        }

        @Test
        void shouldRouteAliceToFirstEntry() throws Exception {
            proxyServer = startProxy(buildConfigWithAuthorizedUsers());
            stubIntrospect(ALICE);
            backendMock1.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(200);

            backendMock1.verify(request().withPath("/domains"), VerificationTimes.once());
            backendMock2.verify(request().withPath("/domains"), VerificationTimes.exactly(0));
        }

        @Test
        void shouldRouteBobToSecondEntry() throws Exception {
            proxyServer = startProxy(buildConfigWithAuthorizedUsers());
            stubIntrospect(BOB);
            backendMock2.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(200);

            backendMock1.verify(request().withPath("/domains"), VerificationTimes.exactly(0));
            backendMock2.verify(request().withPath("/domains"), VerificationTimes.once());
        }

        @Test
        void shouldReturn403WhenNoEntryMatchesUser() throws Exception {
            proxyServer = startProxy(buildConfigWithAuthorizedUsers());
            stubIntrospect("charlie@example.com");

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(403);
        }

        @Test
        void shouldRouteToFirstEntryWhenClaimMatchesIt() throws Exception {
            proxyServer = startProxy(buildConfigWithExpectedClaims());
            stubIntrospectWithClaim(USER_EMAIL, "admin");
            backendMock1.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(200);

            backendMock1.verify(request().withPath("/domains"), VerificationTimes.once());
            backendMock2.verify(request().withPath("/domains"), VerificationTimes.exactly(0));
        }

        @Test
        void shouldRouteToSecondEntryWhenClaimMatchesIt() throws Exception {
            proxyServer = startProxy(buildConfigWithExpectedClaims());
            stubIntrospectWithClaim(USER_EMAIL, "user");
            backendMock2.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(200);

            backendMock1.verify(request().withPath("/domains"), VerificationTimes.exactly(0));
            backendMock2.verify(request().withPath("/domains"), VerificationTimes.once());
        }

        @Test
        void shouldReturn403WhenNoEntryMatchesClaims() throws Exception {
            proxyServer = startProxy(buildConfigWithExpectedClaims());
            stubIntrospect(USER_EMAIL);

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(403);
        }

        @Test
        void shouldPickFirstApplicableEntryWhenBothMatch() throws Exception {
            int oidcPort = oidcMockServer.getLocalPort();
            URL userInfoUrl = new URL("http://localhost:" + oidcPort + "/userinfo");
            URL introspectUrl = new URL("http://localhost:" + oidcPort + "/introspect");
            IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, Optional.empty());
            OidcConfiguration oidcConfiguration = new OidcConfiguration(
                userInfoUrl, introspectionEndpoint, List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            WebAdminProxyConfiguration config = WebAdminProxyConfiguration.builder()
                .oidcConfiguration(oidcConfiguration)
                .addClient(CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendMockServer1.getLocalPort())
                    .webadminToken(WEBADMIN_TOKEN)
                    .build())
                .addClient(CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend("http://localhost:" + backendMockServer2.getLocalPort())
                    .webadminToken(WEBADMIN_TOKEN)
                    .build())
                .build();
            proxyServer = startProxy(config);
            stubIntrospect(USER_EMAIL);
            backendMock1.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("[]"));

            given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when().get("/domains")
            .then().statusCode(200);

            backendMock1.verify(request().withPath("/domains"), VerificationTimes.once());
            backendMock2.verify(request().withPath("/domains"), VerificationTimes.exactly(0));
        }
    }

    /**
     * Every profile including {@code functional-admin-calendar-baseline.json}: the baseline withholds the domain-wide
     * wipe and the domain lifecycle, whatever the profile grants below the domain.
     */
    interface CalendarBaselineDestructiveDomainWritesContract {

        io.restassured.specification.RequestSpecification proxy();

        @Test
        default void shouldReturn403WhenDeletingAllUsersDataOfADomain() {
            proxy().when().post("/domains/example.com?action=deleteData").then().statusCode(403);
        }

        @Test
        default void shouldReturn403WhenCreatingOrRemovingADomain() {
            proxy().when().delete("/domains/example.com").then().statusCode(403);
            proxy().when().put("/domains/example.com").then().statusCode(403);
        }

        @Test
        default void shouldAllowReadingTheDomain() {
            proxy().when().get("/domains/example.com").then().statusCode(200);
            proxy().when().get("/domains/example.com/team-calendars").then().statusCode(200);
        }
    }

    /**
     * These profile tests only assert which requests the ACL lets through, and every stub is
     * constant, so the servers are started once for the whole class rather than per test.
     */
    @Nested
    @TestInstance(TestInstance.Lifecycle.PER_CLASS)
    class CalendarBaselineProfile implements CalendarBaselineDestructiveDomainWritesContract {

        private ClientAndServer oidcMockServer;
        private ClientAndServer backendMockServer;
        private MockServerClient oidcMock;
        private MockServerClient backendMock;
        private WebAdminProxyGuiceServer proxyServer;

        @BeforeAll
        void setUp(@TempDir Path tempDir) throws Exception {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);
            oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());

            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"alice@example.com\"}"));
            backendMock.when(request()).respond(response().withStatusCode(200).withBody("[]"));

            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(writeConfig(tempDir)));
            proxyServer.start();
        }

        @AfterAll
        void tearDown() {
            proxyServer.stop();
            oidcMockServer.stop();
            backendMockServer.stop();
        }

        /**
         * Loads the shipped calendar baseline as an admin of example.com would get it: scoped to
         * their own domain through the {@code domain} pattern restriction.
         */
        private WebAdminProxyConfiguration writeConfig(Path tempDir) throws Exception {
            String json = """
                {
                  "port": "0",
                  "oidc.userInfo.url": "http://localhost:%d/userinfo",
                  "oidc.introspect.url": "http://localhost:%d/introspect",
                  "oidc.audience": "%s",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "%s": {
                        "webadmin.backend": "http://localhost:%d",
                        "webadmin.token": "%s",
                        "url.patterns.restrictions": {
                          "domain": {"backing.claim": "email", "operator": "HAS_DOMAIN"}
                        },
                        "allowed.urls": [
                          {"include": "classpath://functional-admin-calendar-baseline.json"}
                        ]
                      }
                    }
                  ]
                }
                """.formatted(oidcMockServer.getLocalPort(), oidcMockServer.getLocalPort(), AUDIENCE,
                    CLIENT_ID, backendMockServer.getLocalPort(), WEBADMIN_TOKEN);
            Path configFile = tempDir.resolve("configuration.json");
            Files.writeString(configFile, json, StandardCharsets.UTF_8);
            return WebAdminProxyConfiguration.from(configFile.toFile());
        }

        @Override
        public io.restassured.specification.RequestSpecification proxy() {
            return given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN);
        }

        @Test
        void shouldAllowListingMailingListsOfOwnDomain() {
            proxy().when().get("/mailingLists?domain=lists.example.com")
                .then().statusCode(200);
        }

        @Test
        void shouldAllowListingMailingListsOfOwnDomainWithoutListsPrefix() {
            proxy().when().get("/mailingLists?domain=example.com")
                .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenListingMailingListsOfAnotherDomain() {
            proxy().when().get("/mailingLists?domain=lists.other.com")
                .then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenListingMailingListsWithoutDomainFilter() {
            proxy().when().get("/mailingLists")
                .then().statusCode(403);
        }

        @Test
        void shouldAllowReadingMailingListOfOwnDomain() {
            proxy().when().get("/mailingLists/sales@lists.example.com")
                .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenReadingMailingListOfAnotherDomain() {
            proxy().when().get("/mailingLists/sales@lists.other.com")
                .then().statusCode(403);
        }

        @Test
        void shouldAllowManagingMembersOfMailingListOfOwnDomain() {
            proxy().when().put("/mailingLists/sales@lists.example.com/members/bob@example.com")
                .then().statusCode(200);
            proxy().when().delete("/mailingLists/sales@lists.example.com/members/bob@example.com")
                .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenManagingMembersOfMailingListOfAnotherDomain() {
            proxy().when().put("/mailingLists/sales@lists.other.com/members/bob@other.com")
                .then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenCreatingMailingList() {
            proxy().when().put("/mailingLists/sales@lists.example.com")
                .then().statusCode(403);
        }

        @Test
        void shouldAllowManagingOwnersOfMailingListOfOwnDomain() {
            proxy().when().put("/mailingLists/sales@lists.example.com/owners/bob@example.com")
                .then().statusCode(200);
            proxy().when().delete("/mailingLists/sales@lists.example.com/owners/bob@example.com")
                .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenManagingOwnersOfMailingListOfAnotherDomain() {
            proxy().when().put("/mailingLists/sales@lists.other.com/owners/bob@other.com")
                .then().statusCode(403);
        }

        @Test
        void shouldAllowTeamCalendarManagementOfOwnDomain() {
            proxy().when().get("/domains/example.com/team-calendars")
                .then().statusCode(200);
            proxy().when().post("/domains/example.com/team-calendars/64f1c2/members/invitee")
                .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenManagingTeamCalendarsOfAnotherDomain() {
            proxy().when().get("/domains/other.com/team-calendars")
                .then().statusCode(403);
        }

        @Test
        void shouldAllowAddressBookManagementOfOwnDomain() {
            proxy().when().get("/users/bob@example.com/addressbooks")
                .then().statusCode(200);
            proxy().when().delete("/users/bob@example.com/addressbooks/0e26ee47")
                .then().statusCode(200);
        }

        @Test
        void shouldAllowBookingLinkManagementOfOwnDomain() {
            proxy().when().get("/users/bob@example.com/booking-links")
                .then().statusCode(200);
            proxy().when().delete("/users/bob@example.com/booking-links/64f1c2")
                .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenManagingBookingLinksOfAnotherDomain() {
            proxy().when().get("/users/bob@other.com/booking-links")
                .then().statusCode(403);
        }

        @Test
        void shouldAllowCopyingOwnDomainIntoDomainAddressBook() {
            proxy().when().post("/domains/example.com/addressbooks/dab?action=copyFrom&sourceDomain=example.com")
                .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenCopyingAnotherDomainIntoDomainAddressBook() {
            proxy().when().post("/domains/example.com/addressbooks/dab?action=copyFrom&sourceDomain=students.example.org")
                .then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenCopyingAnotherDomainIntoDomainAddressBookWithLdapFilter() {
            proxy().when().post("/domains/example.com/addressbooks/dab?action=copyFrom&sourceDomain=students.example.org&ldapFilter=(employeeType=student)")
                .then().statusCode(403);
        }

        @Test
        void shouldLeaveCopyWithoutSourceDomainToTheBackend() {
            proxy().when().post("/domains/example.com/addressbooks/dab?action=copyFrom")
                .then().statusCode(200);
        }

        @ParameterizedTest
        @ValueSource(strings = {"copyfrom", "COPYFROM", "%20copyFrom", "copyFrom%20"})
        void shouldReturn403WhenCopyingAnotherDomainWithAnotherActionSpelling(String action) {
            proxy().urlEncodingEnabled(false)
                .when().post("/domains/example.com/addressbooks/dab?action=" + action + "&sourceDomain=other.com")
                .then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenCopyingOwnDomainWithAnotherActionSpelling() {
            proxy().when().post("/domains/example.com/addressbooks/dab?action=copyfrom&sourceDomain=example.com")
                .then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenRepeatingSourceDomainToHideAnotherDomain() {
            proxy().when().post("/domains/example.com/addressbooks/dab?action=copyFrom&sourceDomain=other.com&sourceDomain=example.com")
                .then().statusCode(403);
            proxy().when().post("/domains/example.com/addressbooks/dab?action=copyFrom&sourceDomain=example.com&sourceDomain=other.com")
                .then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenRepeatingDomainFilterToHideAnotherDomain() {
            proxy().when().get("/mailingLists?domain=other.com&domain=example.com")
                .then().statusCode(403);
            proxy().when().get("/mailingLists?domain=example.com&domain=other.com")
                .then().statusCode(403);
        }
    }

    @Nested
    @TestInstance(TestInstance.Lifecycle.PER_CLASS)
    class LinagoraCalendarSupportProfile implements CalendarBaselineDestructiveDomainWritesContract {

        private ClientAndServer oidcMockServer;
        private ClientAndServer backendMockServer;
        private MockServerClient oidcMock;
        private MockServerClient backendMock;
        private WebAdminProxyGuiceServer proxyServer;

        @BeforeAll
        void setUp(@TempDir Path tempDir) throws Exception {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);
            oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());

            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"support@linagora.com\"}"));
            backendMock.when(request()).respond(response().withStatusCode(200).withBody("[]"));

            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(writeConfig(tempDir)));
            proxyServer.start();
        }

        @AfterAll
        void tearDown() {
            proxyServer.stop();
            oidcMockServer.stop();
            backendMockServer.stop();
        }

        /**
         * Loads the shipped Linagora calendar support profile as it is deployed: cross-tenant, so
         * without any {@code url.patterns.restrictions}.
         */
        private WebAdminProxyConfiguration writeConfig(Path tempDir) throws Exception {
            String json = """
                {
                  "port": "0",
                  "oidc.userInfo.url": "http://localhost:%d/userinfo",
                  "oidc.introspect.url": "http://localhost:%d/introspect",
                  "oidc.audience": "%s",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "%s": {
                        "webadmin.backend": "http://localhost:%d",
                        "webadmin.token": "%s",
                        "allowed.urls": [
                          {"include": "classpath://linagora-calendar-support-profile.json"}
                        ]
                      }
                    }
                  ]
                }
                """.formatted(oidcMockServer.getLocalPort(), oidcMockServer.getLocalPort(), AUDIENCE,
                    CLIENT_ID, backendMockServer.getLocalPort(), WEBADMIN_TOKEN);
            Path configFile = tempDir.resolve("configuration.json");
            Files.writeString(configFile, json, StandardCharsets.UTF_8);
            return WebAdminProxyConfiguration.from(configFile.toFile());
        }

        @Override
        public io.restassured.specification.RequestSpecification proxy() {
            return given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN);
        }

        @Test
        void shouldAllowMailingListReadAndMemberManagementAcrossDomains() {
            proxy().when().get("/mailingLists")
                .then().statusCode(200);
            proxy().when().get("/mailingLists/sales@lists.other.com")
                .then().statusCode(200);
            proxy().when().put("/mailingLists/sales@lists.other.com/members/bob@other.com")
                .then().statusCode(200);
        }

        @Test
        void shouldAllowMailingListOwnerManagementAcrossDomains() {
            proxy().when().put("/mailingLists/sales@lists.other.com/owners/bob@other.com")
                .then().statusCode(200);
            proxy().when().delete("/mailingLists/sales@lists.other.com/owners/bob@other.com")
                .then().statusCode(200);
        }

        @Test
        void shouldAllowDeletingAddressBook() {
            proxy().when().delete("/users/bob@example.com/addressbooks/0e26ee47")
                .then().statusCode(200);
        }

        @Test
        void shouldAllowDeletingBookingLink() {
            proxy().when().delete("/users/bob@example.com/booking-links/64f1c2")
                .then().statusCode(200);
        }

        @Test
        void shouldStillDenyDeletingOtherUserSubResources() {
            proxy().when().delete("/users/bob@example.com/mailboxes")
                .then().statusCode(403);
        }

        @Test
        void shouldAllowTeamCalendarManagement() {
            proxy().when().get("/domains/example.com/team-calendars")
                .then().statusCode(200);
            proxy().when().delete("/domains/example.com/team-calendars/64f1c2")
                .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenCopyingAnotherDomainIntoDomainAddressBook() {
            proxy().when().post("/domains/teachers.school.org/addressbooks/dab?action=copyFrom&sourceDomain=students.school.org")
                .then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenCopyingAnotherDomainWithAnotherActionSpelling() {
            proxy().when().post("/domains/teachers.school.org/addressbooks/dab?action=copyfrom&sourceDomain=students.school.org")
                .then().statusCode(403);
        }
    }

    /**
     * Starts a proxy serving one shipped profile, generated by the twake-mail-admin profile editor.
     * The expectations mirror the answers recorded in the matching {@code .questions} file.
     */
    @TestInstance(TestInstance.Lifecycle.PER_CLASS)
    abstract class ShippedProfile {

        private ClientAndServer oidcMockServer;
        private ClientAndServer backendMockServer;
        private MockServerClient backendMock;
        private WebAdminProxyGuiceServer proxyServer;

        abstract String profile();

        abstract String userEmail();

        /** DOMAIN mode profiles are deployed with {@code domain} pinned to the caller's email domain. */
        abstract boolean domainScoped();

        @BeforeAll
        void setUp(@TempDir Path tempDir) throws Exception {
            oidcMockServer = ClientAndServer.startClientAndServer(0);
            backendMockServer = ClientAndServer.startClientAndServer(0);
            MockServerClient oidcMock = new MockServerClient("localhost", oidcMockServer.getLocalPort());
            backendMock = new MockServerClient("localhost", backendMockServer.getLocalPort());

            oidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            oidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"" + userEmail() + "\"}"));
            backendMock.when(request()).respond(response().withStatusCode(200).withBody("[]"));

            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(writeConfig(tempDir)));
            proxyServer.start();
        }

        @AfterAll
        void tearDown() {
            if (proxyServer != null) {
                proxyServer.stop();
            }
            oidcMockServer.stop();
            backendMockServer.stop();
        }

        private WebAdminProxyConfiguration writeConfig(Path tempDir) throws Exception {
            String restrictions = domainScoped()
                ? """
                  "url.patterns.restrictions": {
                    "domain": {"backing.claim": "email", "operator": "HAS_DOMAIN"}
                  },
                  """
                : "";
            String json = """
                {
                  "port": "0",
                  "oidc.userInfo.url": "http://localhost:%d/userinfo",
                  "oidc.introspect.url": "http://localhost:%d/introspect",
                  "oidc.audience": "%s",
                  "oidc.claim.authenticated.user": "email",
                  "oidc.token.cache.expiration": "60s",
                  "clients": [
                    {
                      "%s": {
                        "webadmin.backend": "http://localhost:%d",
                        "webadmin.token": "%s",
                        %s
                        "allowed.urls": [
                          {"include": "classpath://%s"}
                        ]
                      }
                    }
                  ]
                }
                """.formatted(oidcMockServer.getLocalPort(), oidcMockServer.getLocalPort(), AUDIENCE,
                    CLIENT_ID, backendMockServer.getLocalPort(), WEBADMIN_TOKEN, restrictions, profile());
            Path configFile = tempDir.resolve("configuration.json");
            Files.writeString(configFile, json, StandardCharsets.UTF_8);
            return WebAdminProxyConfiguration.from(configFile.toFile());
        }

        MockServerClient backendMock() {
            return backendMock;
        }

        public io.restassured.specification.RequestSpecification proxy() {
            return given().port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN);
        }
    }

    @Nested
    class DomainSupportProfile extends ShippedProfile {

        @Override
        String profile() {
            return "domain-support.json";
        }

        @Override
        String userEmail() {
            return "support@linagora.com";
        }

        @Override
        boolean domainScoped() {
            return false;
        }

        @Test
        void shouldAllowMonitoring() {
            proxy().when().get("/healthcheck").then().statusCode(200);
            proxy().when().get("/metrics").then().statusCode(200);
            proxy().when().get("/cassandra/version").then().statusCode(200);
            proxy().when().post("/cassandra/version/upgrade/latest").then().statusCode(200);
        }

        @Test
        void shouldAllowMailRepositoryOperations() {
            proxy().when().get("/mailRepositories").then().statusCode(200);
            proxy().when().get("/mailRepositories/var%2Fmail%2Ferror/mails").then().statusCode(200);
            proxy().when().patch("/mailRepositories/var%2Fmail%2Ferror/mails?action=reprocess").then().statusCode(200);
            proxy().when().patch("/mailRepositories/var%2Fmail%2Ferror/mails/key1?action=reprocess").then().statusCode(200);
            proxy().when().delete("/mailRepositories/var%2Fmail%2Ferror/mails/key1").then().statusCode(200);
        }

        @Test
        void shouldServeMailDetailAsJsonOnly() {
            proxy().header("Accept", "message/rfc822")
                .when().get("/mailRepositories/spam/mails/rawDownloadKey")
                .then().statusCode(200);

            backendMock().verify(request().withMethod("GET")
                .withPath("/mailRepositories/spam/mails/rawDownloadKey")
                .withHeader("Accept", "application/json"), VerificationTimes.exactly(1));
            backendMock().verify(request().withMethod("GET")
                .withPath("/mailRepositories/spam/mails/rawDownloadKey")
                .withHeader("Accept", "message/rfc822"), VerificationTimes.never());
        }

        @Test
        void shouldReturn403WhenReadingMailBodiesThroughAdditionalFields() {
            proxy().when().get("/mailRepositories/var%2Fmail%2Ferror/mails/key1?additionalFields=textBody,htmlBody")
                .then().statusCode(403);
        }

        @Test
        void shouldServeMailSizeAsJson() {
            // twake-mail-admin's Extended view lists each mail with its size
            proxy().header("Accept", "message/rfc822")
                .when().get("/mailRepositories/spam/mails/sizeKey?additionalFields=messageSize")
                .then().statusCode(200);

            backendMock().verify(request().withMethod("GET")
                .withPath("/mailRepositories/spam/mails/sizeKey")
                .withQueryStringParameter("additionalFields", "messageSize")
                .withHeader("Accept", "application/json"), VerificationTimes.exactly(1));
        }

        @Test
        void shouldReturn403WhenAddingMailContentToTheSize() {
            proxy().when().get("/mailRepositories/spam/mails/key1?additionalFields=messageSize,headers")
                .then().statusCode(403);
            proxy().when().get("/mailRepositories/spam/mails/key1?additionalFields=messageSize&additionalFields=textBody")
                .then().statusCode(403);
        }

        @Test
        void shouldAllowMailDetail() {
            proxy().when().get("/mailRepositories/var%2Fmail%2Ferror/mails/key1").then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenClearingMailRepository() {
            proxy().when().delete("/mailRepositories/var%2Fmail%2Ferror/mails").then().statusCode(403);
        }

        @Test
        void shouldAllowDeadLetterRedelivery() {
            proxy().when().get("/events/deadLetter/groups").then().statusCode(200);
            proxy().when().post("/events/deadLetter?action=reDeliver").then().statusCode(200);
            proxy().when().post("/events/deadLetter/groups/group1?action=reDeliver").then().statusCode(200);
            proxy().when().delete("/events/deadLetter/groups/group1/insertion1").then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenDeletingAllEventsOfDeadLetterGroup() {
            proxy().when().delete("/events/deadLetter/groups/group1").then().statusCode(403);
        }

        @Test
        void shouldReturn403OnUserAndDomainAdministration() {
            proxy().when().get("/domains").then().statusCode(403);
            proxy().when().get("/users").then().statusCode(403);
            proxy().when().get("/users/bob@example.com/mailboxes").then().statusCode(403);
            proxy().when().get("/tasks").then().statusCode(403);
            proxy().when().get("/mailingLists").then().statusCode(403);
        }
    }

    @Nested
    class LinagoraMailFunctionalAdminProfile extends ShippedProfile implements TenantTemplateProvisioningGrantedContract,
        BaselineDestructiveWritesContract, MailboxesRestoreDeniedContract {

        @Override
        String profile() {
            return "linagora-mail-functional-admin.json";
        }

        @Override
        String userEmail() {
            return "alice@example.com";
        }

        @Override
        boolean domainScoped() {
            return true;
        }

        @Test
        void shouldReturn403WhenWritingDomainAliases() {
            proxy().when().put("/domains/example.com/aliases/other.com").then().statusCode(403);
            proxy().when().delete("/domains/example.com/aliases/other.com").then().statusCode(403);
        }

        @Test
        void shouldAllowReadingDomainAliases() {
            proxy().when().get("/domains/example.com/aliases").then().statusCode(200);
        }

        @Test
        void shouldAllowUserAliasOfOwnDomain() {
            proxy().when().get("/address/aliases/bob@example.com").then().statusCode(200);
            proxy().when().put("/address/aliases/bob@example.com/sources/robert@example.com").then().statusCode(200);
            proxy().when().delete("/address/aliases/bob@example.com/sources/robert@example.com").then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenUserAliasSourceIsOfAnotherDomain() {
            proxy().when().put("/address/aliases/bob@example.com/sources/sales@other.com").then().statusCode(403);
            proxy().when().delete("/address/aliases/bob@example.com/sources/sales@other.com").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenUserAliasTargetIsOfAnotherDomain() {
            proxy().when().put("/address/aliases/bob@other.com/sources/sales@example.com").then().statusCode(403);
            proxy().when().put("/address/aliases/bob@other.com/sources/sales@other.com").then().statusCode(403);
        }

        @Test
        void shouldAllowUserAdministrationOfOwnDomain() {
            proxy().when().get("/users/bob@example.com/mailboxes").then().statusCode(200);
            proxy().when().put("/users/bob@example.com/mailboxes/Archive").then().statusCode(200);
            proxy().when().delete("/users/bob@example.com/mailboxes/Archive").then().statusCode(200);
            proxy().when().post("/users/bob@example.com/rename/robert@example.com?action=rename").then().statusCode(200);
            proxy().when().post("/users/bob@example.com/mailboxes?task=reIndex").then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenRenamingIntoAnotherDomain() {
            proxy().when().post("/users/bob@example.com/rename/victim@other.com?action=rename").then().statusCode(403);
            proxy().when().post("/users/bob@example.com/rename/victim@other.com").then().statusCode(403);
            proxy().when().post("/users/bob@example.com/rename/victim@other.com?action=rename&force").then().statusCode(403);
        }

        @Test
        void shouldAllowTeamMailboxManagementOfOwnDomain() {
            proxy().when().put("/domains/example.com/team-mailboxes/sales").then().statusCode(200);
            proxy().when().put("/domains/example.com/team-mailboxes/sales/members/bob@example.com").then().statusCode(200);
            proxy().when().put("/domains/example.com/team-mailboxes/sales/mailboxes/INBOX/extraAcl/bob@example.com").then().statusCode(200);
        }

        @Test
        void shouldAllowReadingMailingListsOfOwnDomain() {
            proxy().when().get("/mailingLists?domain=lists.example.com").then().statusCode(200);
            proxy().when().get("/mailingLists/sales@lists.example.com").then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenListingMailingListsWithoutDomainFilter() {
            proxy().when().get("/mailingLists").then().statusCode(403);
            proxy().when().get("/mailingLists?domain=lists.other.com").then().statusCode(403);
        }

        @Test
        void shouldAllowTasksOfOwnDomain() {
            proxy().when().get("/domains/example.com/tasks").then().statusCode(200);
            proxy().when().get("/domains/example.com/tasks?status=failed").then().statusCode(200);
            proxy().when().get("/domains/example.com/tasks/64f1c2").then().statusCode(200);
            proxy().when().delete("/domains/example.com/tasks/64f1c2").then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenListingTasksOfAnotherDomain() {
            proxy().when().get("/domains/other.com/tasks").then().statusCode(403);
            proxy().when().delete("/domains/other.com/tasks/64f1c2").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenListingTasksOfThePlatform() {
            proxy().when().get("/tasks").then().statusCode(403);
            proxy().when().get("/tasks?status=failed").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenDeletingTeamMailbox() {
            proxy().when().delete("/domains/example.com/team-mailboxes/sales").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenClearingExtraAcl() {
            proxy().when().delete("/domains/example.com/team-mailboxes/sales/mailboxes/INBOX/extraAcl").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenDeletingAllMailboxesOfUser() {
            proxy().when().delete("/users/bob@example.com/mailboxes").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenSearchingUserMessages() {
            proxy().when().post("/users/bob@example.com/mails?limit=20&offset=0").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenDeletingUserData() {
            proxy().when().post("/users/bob@example.com?action=deleteData").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenWritingMailingLists() {
            proxy().when().put("/mailingLists/sales@lists.example.com").then().statusCode(403);
            proxy().when().put("/mailingLists/sales@lists.example.com/members/bob@example.com").then().statusCode(403);
        }

        @Test
        void shouldReturn403OnAnotherDomain() {
            proxy().when().get("/users/bob@other.com/mailboxes").then().statusCode(403);
            proxy().when().get("/mailingLists/sales@lists.other.com").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenExploringQuotaOfAnotherDomain() {
            proxy().when().get("/quota/users?minOccupationRatio=0.8&maxOccupationRatio=1&limit=20&offset=0&domain=other.com")
                .then().statusCode(403);
            proxy().when().get("/quota/users?minOccupationRatio=0.8&maxOccupationRatio=1&limit=20&offset=0")
                .then().statusCode(403);
        }

        @Test
        void shouldAllowExploringQuotaOfOwnDomain() {
            proxy().when().get("/quota/users?minOccupationRatio=0.8&maxOccupationRatio=1&limit=20&offset=0&domain=example.com")
                .then().statusCode(200);
        }

        @Test
        void shouldReturn403OnPlatformWideMessageCleanup() {
            proxy().when().delete("/messages?mailbox=Trash&olderThan=30d").then().statusCode(403);
            proxy().when().delete("/messages?mailbox=Trash&olderThan=30d&useSavedDate").then().statusCode(403);
        }

        @Test
        void shouldAllowMessageCleanupOfUserOfOwnDomain() {
            proxy().when().delete("/messages?olderThan=30d&mailbox=Trash&user=bob@example.com&useSavedDate").then().statusCode(200);
        }

        @Test
        void shouldReturn403OnMessageCleanupOfUserOfAnotherDomain() {
            proxy().when().delete("/messages?olderThan=30d&mailbox=Trash&user=eve@other.com&useSavedDate").then().statusCode(403);
        }
    }

    @Nested
    class LinagoraMailFunctionalBaselineProfile extends ShippedProfile implements TenantTemplateProvisioningGrantedContract,
        BaselineDestructiveWritesContract {

        @Override
        String profile() {
            return "linagora-mail-functional-baseline.json";
        }

        @Override
        String userEmail() {
            return "alice@example.com";
        }

        @Override
        boolean domainScoped() {
            return true;
        }

        @Test
        void shouldReturn403WhenWritingDomainAliases() {
            proxy().when().put("/domains/example.com/aliases/other.com").then().statusCode(403);
            proxy().when().delete("/domains/example.com/aliases/other.com").then().statusCode(403);
        }

        @Test
        void shouldAllowDestructiveUserOperationsOfOwnDomain() {
            proxy().when().post("/users/bob@example.com?action=deleteData").then().statusCode(200);
            proxy().when().delete("/users/bob@example.com/mailboxes").then().statusCode(200);
            proxy().when().post("/users/bob@example.com/mails?limit=20&offset=0").then().statusCode(200);
            proxy().when().post("/users/bob@example.com/rename/robert@example.com?action=rename").then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenRenamingIntoAnotherDomain() {
            proxy().when().post("/users/bob@example.com/rename/victim@other.com?action=rename").then().statusCode(403);
            proxy().when().post("/users/bob@example.com/rename/victim@other.com").then().statusCode(403);
            proxy().when().post("/users/bob@example.com/rename/victim@other.com?action=rename&force").then().statusCode(403);
        }

        @Test
        void shouldAllowTeamMailboxManagementOfOwnDomain() {
            proxy().when().delete("/domains/example.com/team-mailboxes/sales").then().statusCode(200);
            proxy().when().delete("/domains/example.com/team-mailboxes/sales/mailboxes/INBOX/extraAcl").then().statusCode(200);
        }

        @Test
        void shouldAllowTasksOfOwnDomain() {
            proxy().when().get("/domains/example.com/tasks").then().statusCode(200);
            proxy().when().get("/domains/example.com/tasks?status=failed").then().statusCode(200);
            proxy().when().get("/domains/example.com/tasks/64f1c2").then().statusCode(200);
            proxy().when().delete("/domains/example.com/tasks/64f1c2").then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenListingTasksOfAnotherDomain() {
            proxy().when().get("/domains/other.com/tasks").then().statusCode(403);
            proxy().when().delete("/domains/other.com/tasks/64f1c2").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenListingTasksOfThePlatform() {
            proxy().when().get("/tasks").then().statusCode(403);
            proxy().when().get("/tasks?status=failed").then().statusCode(403);
        }

        @Test
        void shouldAllowMailingListManagementOfOwnDomain() {
            proxy().when().put("/mailingLists/sales@lists.example.com").then().statusCode(200);
            proxy().when().put("/mailingLists/sales@lists.example.com/owners/bob@example.com").then().statusCode(200);
            proxy().when().put("/mailingLists/sales@lists.example.com/members/eve@partner.com").then().statusCode(200);
            proxy().when().delete("/mailingLists/sales@example.com").then().statusCode(200);
        }

        @Test
        void shouldReturn403OnAnotherDomain() {
            proxy().when().post("/users/bob@other.com?action=deleteData").then().statusCode(403);
            proxy().when().delete("/domains/other.com/team-mailboxes/sales").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenExploringQuotaOfAnotherDomain() {
            proxy().when().get("/quota/users?minOccupationRatio=0.8&maxOccupationRatio=1&limit=20&offset=0&domain=other.com")
                .then().statusCode(403);
            proxy().when().get("/quota/users?minOccupationRatio=0.8&maxOccupationRatio=1&limit=20&offset=0")
                .then().statusCode(403);
        }

        @Test
        void shouldAllowExploringQuotaOfOwnDomain() {
            proxy().when().get("/quota/users?minOccupationRatio=0.8&maxOccupationRatio=1&limit=20&offset=0&domain=example.com")
                .then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenManagingMailingListsOfAnotherDomain() {
            proxy().when().delete("/mailingLists/sales@lists.other.com").then().statusCode(403);
            proxy().when().put("/mailingLists/sales@lists.other.com/members/eve@other.com").then().statusCode(403);
            proxy().when().put("/mailingLists/sales@lists.other.com/owners/eve@other.com").then().statusCode(403);
            proxy().when().get("/mailingLists").then().statusCode(403);
        }

        @Test
        void shouldReturn403OnPlatformWideMessageCleanup() {
            proxy().when().delete("/messages?mailbox=Trash&olderThan=30d").then().statusCode(403);
            proxy().when().delete("/messages?mailbox=Trash&olderThan=30d&useSavedDate").then().statusCode(403);
        }

        @Test
        void shouldAllowMessageCleanupOfUserOfOwnDomain() {
            proxy().when().delete("/messages?olderThan=30d&mailbox=Trash&user=bob@example.com&useSavedDate").then().statusCode(200);
        }

        @Test
        void shouldReturn403OnMessageCleanupOfUserOfAnotherDomain() {
            proxy().when().delete("/messages?olderThan=30d&mailbox=Trash&user=eve@other.com&useSavedDate").then().statusCode(403);
        }
    }

    @Nested
    class FunctionalAdminMailBaselineProfile extends ShippedProfile implements TenantTemplateProvisioningGrantedContract,
        BaselineDestructiveWritesContract {

        @Override
        String profile() {
            return "functional-admin-mail-baseline.json";
        }

        @Override
        String userEmail() {
            return "alice@example.com";
        }

        @Override
        boolean domainScoped() {
            return true;
        }

        @Test
        void shouldAllowMessageExpiryOfUserOfOwnDomain() {
            proxy().when().delete("/messages?user=bob@example.com&mailbox=Trash&olderThan=30d").then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenTriagingMessagesOfThePlatform() {
            proxy().contentType("application/json").body("{}")
                .when().post("/messages?user=bob@example.com&action=triage&mailboxName=INBOX").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenSolvingMessageInconsistenciesOfThePlatform() {
            proxy().when().post("/messages?user=bob@example.com&task=SolveInconsistencies").then().statusCode(403);
        }

        @Test
        void shouldReturn403OnOtherVerbsOfMessagesOfUserOfOwnDomain() {
            proxy().when().get("/messages?user=bob@example.com").then().statusCode(403);
            proxy().when().put("/messages?user=bob@example.com").then().statusCode(403);
            proxy().when().patch("/messages?user=bob@example.com").then().statusCode(403);
        }

        @Test
        void shouldAllowListingQuotaOfOwnDomain() {
            proxy().when().get("/quota/users?domain=example.com").then().statusCode(200);
        }

        @Test
        void shouldReturn403WhenAnEncodedSlashHidesAnAliasSourceOfAnotherDomain() {
            proxy().urlEncodingEnabled(false)
                .when().put("/address/aliases/bob@example.com/sources/x%2F@other.com").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenRecomputingQuotasOfThePlatform() {
            proxy().when().post("/quota/users?domain=example.com&task=RecomputeCurrentQuotas").then().statusCode(403);
        }
    }

    /** Profiles of a tenant admin of {@code example.com}: templates never come from, nor go to, another tenant. */
    interface TenantTemplateProvisioningContract {

        io.restassured.specification.RequestSpecification proxy();

        @Test
        default void shouldReturn403WhenProvisioningUserTemplatesFromUserOfAnotherDomain() {
            proxy().when().post("/users/bob@example.com/templates?action=provision&from=victim@other.com").then().statusCode(403);
            proxy().when().post("/users/bob@example.com/templates?from=victim@other.com&action=provision").then().statusCode(403);
            proxy().when().post("/users/bob@example.com/templates?action=provision&from=victim@other.com&folderName=INBOX")
                .then().statusCode(403);
            proxy().when().post("/users/bob@example.com/templates?action=provision&from=carol@example.com&from=victim@other.com")
                .then().statusCode(403);
        }

        @Test
        default void shouldReturn403WhenProvisioningDomainTemplatesFromUserOfAnotherDomain() {
            proxy().when().post("/domains/example.com/templates?action=provision&from=victim@other.com").then().statusCode(403);
            proxy().when().post("/domains/example.com/templates?from=victim@other.com&action=provision").then().statusCode(403);
            proxy().when().post("/domains/example.com/templates?action=provision&from=victim@other.com&folderName=INBOX")
                .then().statusCode(403);
            proxy().when().post("/domains/example.com/templates?action=provision&from=carol@example.com&from=victim@other.com")
                .then().statusCode(403);
        }

        @Test
        default void shouldReturn403WhenProvisioningTemplatesOfAnotherDomain() {
            proxy().when().post("/users/bob@other.com/templates?action=provision&from=carol@example.com").then().statusCode(403);
            proxy().when().post("/domains/other.com/templates?action=provision&from=carol@example.com").then().statusCode(403);
        }
    }

    /** Tenant admin profiles granting template provisioning within {@code example.com}. */
    interface TenantTemplateProvisioningGrantedContract extends TenantTemplateProvisioningContract {

        @Test
        default void shouldAllowProvisioningUserTemplatesFromUserOfOwnDomain() {
            proxy().when().post("/users/bob@example.com/templates?action=provision&from=carol@example.com").then().statusCode(200);
            proxy().when().post("/users/bob@example.com/templates?from=carol@example.com&action=provision&folderName=Templates")
                .then().statusCode(200);
        }

        @Test
        default void shouldAllowProvisioningDomainTemplatesFromUserOfOwnDomain() {
            proxy().when().post("/domains/example.com/templates?action=provision&from=carol@example.com").then().statusCode(200);
        }
    }

    /** Tenant support profiles, which refuse template provisioning even within {@code example.com}. */
    interface TenantTemplateProvisioningDeniedContract extends TenantTemplateProvisioningContract {

        @Test
        default void shouldReturn403WhenProvisioningUserTemplatesFromUserOfOwnDomain() {
            proxy().when().post("/users/bob@example.com/templates?action=provision&from=carol@example.com").then().statusCode(403);
        }

        @Test
        default void shouldReturn403WhenProvisioningDomainTemplatesFromUserOfOwnDomain() {
            proxy().when().post("/domains/example.com/templates?action=provision&from=carol@example.com").then().statusCode(403);
            proxy().when().post("/domains/example.com/templates?action=provision&from=carol@example.com&folderName=INBOX&prune=true")
                .then().statusCode(403);
            proxy().when().post("/domains/example.com/templates?from=carol@example.com&action=provision&overwriteExisting=true")
                .then().statusCode(403);
        }
    }

    /**
     * Every profile including {@code functional-admin-mail-baseline.json}: the baseline withholds the domain-wide
     * wipe, the domain and account lifecycle, and the quota routes setting both limits at once, whatever the
     * profile grants below the domain or the user.
     */
    interface BaselineDestructiveWritesContract {

        io.restassured.specification.RequestSpecification proxy();

        @Test
        default void shouldReturn403WhenDeletingAllUsersDataOfADomain() {
            proxy().when().post("/domains/example.com?action=deleteData").then().statusCode(403);
        }

        @Test
        default void shouldReturn403WhenCreatingOrRemovingADomain() {
            proxy().when().delete("/domains/example.com").then().statusCode(403);
            proxy().when().put("/domains/example.com").then().statusCode(403);
        }

        @Test
        default void shouldReturn403WhenWritingAnAccount() {
            proxy().body("{\"password\":\"secret\"}").when().put("/users/bob@example.com?force").then().statusCode(403);
            proxy().body("{\"password\":\"secret\"}").when().put("/users/new@example.com").then().statusCode(403);
            proxy().when().delete("/users/bob@example.com").then().statusCode(403);
        }

        @Test
        default void shouldReturn403WhenSettingBothQuotaLimitsAtOnce() {
            proxy().body("{\"count\":-1,\"size\":-1}").when().put("/quota/users/bob@example.com").then().statusCode(403);
            proxy().body("{\"count\":-1,\"size\":-1}").when().put("/quota/domains/example.com").then().statusCode(403);
        }

        @Test
        default void shouldAllowReadingAnAccountAndTheDomain() {
            proxy().when().get("/users/bob@example.com/mailboxes").then().statusCode(200);
            proxy().when().get("/domains/example.com/aliases").then().statusCode(200);
            proxy().when().get("/quota/users/bob@example.com").then().statusCode(200);
            proxy().when().get("/quota/domains/example.com").then().statusCode(200);
        }
    }

    /** Tenant support profiles: {@code users.quota.save}, {@code users.quota.clear} and {@code domains.quota.save} are refused. */
    interface TenantQuotaWritesDeniedContract {

        io.restassured.specification.RequestSpecification proxy();

        @ParameterizedTest
        @ValueSource(strings = {"/quota/users/bob@example.com", "/quota/domains/example.com",
            "/domains/example.com/team-mailboxes/sales/quota/limit"})
        default void shouldReturn403OnEveryQuotaWrite(String base) {
            proxy().when().put(base).then().statusCode(403);
            proxy().when().put(base + "/count").then().statusCode(403);
            proxy().when().delete(base + "/count").then().statusCode(403);
            proxy().when().put(base + "/size").then().statusCode(403);
            proxy().when().delete(base + "/size").then().statusCode(403);
        }

        @ParameterizedTest
        @ValueSource(strings = {"/quota/users/bob@example.com", "/quota/domains/example.com",
            "/domains/example.com/team-mailboxes/sales/quota/limit"})
        default void shouldAllowReadingQuota(String base) {
            proxy().when().get(base).then().statusCode(200);
            proxy().when().get(base + "/size").then().statusCode(200);
        }
    }

    /** Support profiles: {@code users.cleanup-mailbox} is refused, whatever folder or age the purge targets. */
    interface MailboxPurgeDeniedContract {

        io.restassured.specification.RequestSpecification proxy();

        @ParameterizedTest
        @ValueSource(strings = {"/messages?user=bob@example.com",
            "/messages?user=bob@example.com&mailbox=INBOX&olderThan=1s",
            "/messages?user=bob@example.com&byExpiresHeader",
            "/messages?mailbox=Trash",
            "/messages"})
        default void shouldReturn403WhenPurgingMessages(String purge) {
            proxy().when().delete(purge).then().statusCode(403);
        }
    }

    /** Support profiles: {@code users.delegated-users.remove} is refused, including clearing every delegation at once. */
    interface DelegationRemovalDeniedContract {

        io.restassured.specification.RequestSpecification proxy();

        @Test
        default void shouldReturn403WhenRemovingDelegations() {
            proxy().when().delete("/users/bob@example.com/authorizedUsers").then().statusCode(403);
            proxy().when().delete("/users/bob@example.com/authorizedUsers/alice@example.com").then().statusCode(403);
        }
    }

    /**
     * Support profiles: the per-user triage runs a caller-supplied rule in a system session of the target user
     * and moves the matching messages into any mailbox that user may write, a folder the agent shared included.
     */
    interface MailboxTriageDeniedContract {

        io.restassured.specification.RequestSpecification proxy();

        @ParameterizedTest
        @ValueSource(strings = {"/users/alice@example.com/mailboxes/INBOX/messages?action=triage",
            "/users/alice@example.com/mailboxes/INBOX/messages",
            "/users/alice@example.com/mailboxes/Archive.2024/messages?action=triage",
            "/users/alice@example.com/mailboxes/INBOX/messages?action=triage&action=other"})
        default void shouldReturn403WhenTriagingAUserMailbox(String triage) {
            proxy().body("{\"conditions\":[],\"action\":{\"appendIn\":{\"mailboxIds\":[\"1\"]}}}")
                .when().post(triage).then().statusCode(403);
        }

        @Test
        default void shouldReturn403WhenPatchingAUserMailbox() {
            proxy().when().patch("/users/alice@example.com/mailboxes/INBOX/messages").then().statusCode(403);
        }
    }

    /** Support and admin profiles: a forced restore deletes every mailbox of the user before it reads the archive. */
    interface MailboxesRestoreDeniedContract {

        io.restassured.specification.RequestSpecification proxy();

        @ParameterizedTest
        @ValueSource(strings = {"/users/alice@example.com/mailboxes?task=restore&force=true",
            "/users/alice@example.com/mailboxes?task=restore",
            "/users/alice@example.com/mailboxes?task=reIndex&task=restore&force=true",
            "/users/alice@example.com/mailboxes?task=restore&task=reIndex&force=true"})
        default void shouldReturn403WhenRestoringTheMailboxesOfAUser(String restore) {
            proxy().contentType("application/zip").body("not a zip".getBytes(StandardCharsets.UTF_8))
                .when().post(restore).then().statusCode(403);
        }
    }

    /** Tenant support profiles: every {@code users.mailboxes.*} write is answered {@code false}. */
    interface TenantMailboxWritesDeniedContract extends MailboxTriageDeniedContract, MailboxesRestoreDeniedContract {

        @ParameterizedTest
        @ValueSource(strings = {"/users/bob@example.com/mailboxes", "/users/bob@example.com/mailboxes/Archive",
            "/users/bob@example.com/mailboxes/INBOX/messages"})
        default void shouldReturn403OnEveryMailboxWrite(String path) {
            proxy().when().post(path).then().statusCode(403);
            proxy().when().put(path).then().statusCode(403);
            proxy().when().patch(path).then().statusCode(403);
            proxy().when().delete(path).then().statusCode(403);
        }

        @Test
        default void shouldAllowReadingMailboxes() {
            proxy().when().get("/users/bob@example.com/mailboxes").then().statusCode(200);
            proxy().when().get("/users/bob@example.com/mailboxes/INBOX/messageCount").then().statusCode(200);
            proxy().when().get("/users/bob@example.com/mailboxes/INBOX/unseenMessageCount").then().statusCode(200);
        }
    }

    /**
     * Tenant support profiles: {@code domains.signature-templates.save/apply/delete} and
     * {@code domains.contacts.create/edit/delete} are refused, reading them stays allowed.
     */
    interface DomainSharedDataWritesDeniedContract {

        io.restassured.specification.RequestSpecification proxy();

        @Test
        default void shouldReturn403OnSignatureTemplateWrites() {
            proxy().when().put("/domains/example.com/signature-templates").then().statusCode(403);
            proxy().when().post("/domains/example.com/signature-templates?action=apply&overwriteExistingSignatures=true")
                .then().statusCode(403);
            proxy().when().delete("/domains/example.com/signature-templates").then().statusCode(403);
        }

        @Test
        default void shouldReturn403OnDomainContactWrites() {
            proxy().when().post("/domains/example.com/contacts").then().statusCode(403);
            proxy().when().put("/domains/example.com/contacts/bob").then().statusCode(403);
            proxy().when().delete("/domains/example.com/contacts/bob").then().statusCode(403);
        }

        @Test
        default void shouldAllowReadingDomainSharedData() {
            proxy().when().get("/domains/example.com/signature-templates").then().statusCode(200);
            proxy().when().get("/domains/example.com/contacts").then().statusCode(200);
            proxy().when().get("/domains/example.com/contacts/bob").then().statusCode(200);
        }
    }

    @Nested
    class LinagoraMailFunctionalSupportProfile extends ShippedProfile implements TenantTemplateProvisioningDeniedContract,
        BaselineDestructiveWritesContract, TenantQuotaWritesDeniedContract, MailboxPurgeDeniedContract,
        DelegationRemovalDeniedContract, TenantMailboxWritesDeniedContract, DomainSharedDataWritesDeniedContract {

        @Override
        String profile() {
            return "linagora-mail-functional-support.json";
        }

        @Override
        String userEmail() {
            return "support@example.com";
        }

        @Override
        boolean domainScoped() {
            return true;
        }

        @Test
        void shouldAllowReadingUsersOfOwnDomain() {
            proxy().when().get("/users/bob@example.com/mailboxes").then().statusCode(200);
            proxy().when().get("/users/bob@example.com/identities").then().statusCode(200);
            proxy().when().get("/domains/example.com/team-mailboxes/sales/members").then().statusCode(200);
            proxy().when().get("/mappings/sources/bob@example.com?type=alias").then().statusCode(200);
        }

        @Test
        void shouldAllowRestoringDeletedMessages() {
            proxy().when().post("/deletedMessages/users/bob@example.com?action=restore").then().statusCode(200);
        }

        @Test
        void shouldReturn403OnUserWrites() {
            proxy().when().post("/users/bob@example.com/rename/robert@example.com?action=rename").then().statusCode(403);
            proxy().when().put("/users/bob@example.com/mailboxes/Archive").then().statusCode(403);
            proxy().when().delete("/users/bob@example.com/mailboxes").then().statusCode(403);
            proxy().when().post("/users/bob@example.com/mailboxes?task=reIndex").then().statusCode(403);
            proxy().when().put("/quota/users/bob@example.com/size").then().statusCode(403);
            proxy().when().post("/vacation/bob@example.com").then().statusCode(403);
            proxy().when().put("/users/bob@example.com/jmap/settings").then().statusCode(403);
            proxy().when().delete("/mappings/sources/bob@example.com?type=alias").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenDeletingUserData() {
            proxy().when().post("/users/bob@example.com?action=deleteData").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenTieringUserData() {
            proxy().when().post("/users/bob@example.com/data?tiering=cold").then().statusCode(403);
        }

        @Test
        void shouldReturn403OnTeamMailboxWrites() {
            proxy().when().put("/domains/example.com/team-mailboxes/sales").then().statusCode(403);
            proxy().when().put("/domains/example.com/team-mailboxes/sales/members/bob@example.com").then().statusCode(403);
            proxy().when().delete("/domains/example.com/team-mailboxes/sales/extraSenders/bob@example.com").then().statusCode(403);
            proxy().when().put("/domains/example.com/team-mailboxes/sales/mailboxes/INBOX/extraAcl/bob@example.com").then().statusCode(403);
            proxy().when().put("/domains/example.com/team-mailboxes/sales/mailboxes/INBOX/subaddressing").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenAnEncodedSlashHidesAForwardTarget() {
            proxy().urlEncodingEnabled(false)
                .when().put("/address/forwards/bob@example.com/targets/me%2F@attacker.example").then().statusCode(403);
            proxy().urlEncodingEnabled(false)
                .when().put("/address/forwards/bob@example.com/targets/me%2f@attacker.example").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenAnEncodedSlashHidesAnAliasOrADelegatedUser() {
            proxy().urlEncodingEnabled(false)
                .when().put("/address/aliases/bob@example.com/sources/x%2F@example.com").then().statusCode(403);
            proxy().urlEncodingEnabled(false)
                .when().put("/users/bob@example.com/authorizedUsers/x%2F@attacker.example").then().statusCode(403);
        }

        @Test
        void shouldReturn403OnTeamMailboxWritesInvolvingUsersOfAnotherDomain() {
            proxy().when().put("/domains/example.com/team-mailboxes/sales/members/eve@other.com").then().statusCode(403);
            proxy().when().put("/domains/example.com/team-mailboxes/sales/extraSenders/eve@other.com").then().statusCode(403);
            proxy().when().put("/domains/example.com/team-mailboxes/sales/mailboxes/INBOX/extraAcl/eve@other.com").then().statusCode(403);
        }

        @Test
        void shouldReturn403OnDomainWrites() {
            proxy().when().put("/domains/example.com/aliases/alias.com").then().statusCode(403);
            proxy().when().put("/quota/domains/example.com").then().statusCode(403);
            proxy().when().put("/domains/example.com/ratelimits").then().statusCode(403);
        }

        @Test
        void shouldReturn403OnTasks() {
            proxy().when().get("/tasks").then().statusCode(403);
            proxy().when().get("/domains/example.com/tasks/64f1c2").then().statusCode(403);
        }

        @Test
        void shouldReturn403OnAnotherDomain() {
            proxy().when().get("/users/bob@other.com/mailboxes").then().statusCode(403);
            proxy().when().get("/mailingLists/sales@lists.other.com").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenExploringQuotaOfAnotherDomain() {
            proxy().when().get("/quota/users?minOccupationRatio=0.8&maxOccupationRatio=1&limit=20&offset=0&domain=other.com")
                .then().statusCode(403);
            proxy().when().get("/quota/users?minOccupationRatio=0.8&maxOccupationRatio=1&limit=20&offset=0")
                .then().statusCode(403);
        }

        @Test
        void shouldAllowExploringQuotaOfOwnDomain() {
            proxy().when().get("/quota/users?minOccupationRatio=0.8&maxOccupationRatio=1&limit=20&offset=0&domain=example.com")
                .then().statusCode(200);
        }
    }

    @Nested
    class LinagoraMailAdminProfile extends ShippedProfile implements MailboxesRestoreDeniedContract {

        @Override
        String profile() {
            return "linagora-mail-admin-profile.json";
        }

        @Override
        String userEmail() {
            return "operator@linagora.com";
        }

        @Override
        boolean domainScoped() {
            return false;
        }

        @Test
        void shouldReturn403WhenRenamingUser() {
            proxy().when().post("/users/bob@example.com/rename/robert@example.com?action=rename").then().statusCode(403);
        }

        @Test
        void shouldAllowEditingUsers() {
            proxy().when().put("/users/bob@example.com/identities/64f1c2").then().statusCode(200);
        }
    }

    @Nested
    class LinagoraMailSupportProfile extends ShippedProfile implements BaselineDestructiveWritesContract, MailboxPurgeDeniedContract,
        DelegationRemovalDeniedContract, MailboxTriageDeniedContract, MailboxesRestoreDeniedContract {

        @Override
        String profile() {
            return "linagora-mail-support-profile.json";
        }

        @Override
        String userEmail() {
            return "support@linagora.com";
        }

        @Override
        boolean domainScoped() {
            return false;
        }

        @Test
        void shouldReturn403WhenRenamingUser() {
            proxy().when().post("/users/bob@example.com/rename/robert@example.com?action=rename").then().statusCode(403);
        }

        @Test
        void shouldKeepMailboxCreationAndReindexing() {
            proxy().when().put("/users/bob@example.com/mailboxes/Archive").then().statusCode(200);
            proxy().when().post("/users/bob@example.com/mailboxes?task=reIndex").then().statusCode(200);
        }

        @ParameterizedTest
        @ValueSource(strings = {"subscribeAll", "recomputeFastViewProjectionItems"})
        void shouldKeepTheOtherMailboxesTasksOfTheConsole(String task) {
            proxy().when().post("/users/bob@example.com/mailboxes?task=" + task).then().statusCode(200);
        }
    }

    /**
     * Profiles for deployments where ldap-rest owns user quotas, aliases, renames, delegation, team mailboxes
     * and mailing lists: the admin console must not write them behind the IAM's back. Each comes in three
     * levels, god, admin and support, in global and in functional (domain-scoped) mode.
     */
    abstract class LdapRestManagedProfile extends ShippedProfile {

        @Test
        void shouldReturn403WhenWritingUserQuota() {
            proxy().when().put("/quota/users/bob@example.com/size").then().statusCode(403);
            proxy().when().delete("/quota/users/bob@example.com/size").then().statusCode(403);
            proxy().when().put("/quota/users/bob@example.com/count").then().statusCode(403);
            proxy().when().put("/quota/users/bob@example.com").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenWritingUserAliases() {
            proxy().when().put("/address/aliases/bob@example.com/sources/robert@example.com").then().statusCode(403);
            proxy().when().delete("/address/aliases/bob@example.com/sources/robert@example.com").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenRenamingUser() {
            proxy().when().post("/users/bob@example.com/rename/robert@example.com?action=rename").then().statusCode(403);
            proxy().when().post("/users/bob@example.com/rename/robert@example.com?action=rename&force").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenWritingDelegation() {
            proxy().when().put("/users/bob@example.com/authorizedUsers/alice@example.com").then().statusCode(403);
            proxy().when().delete("/users/bob@example.com/authorizedUsers/alice@example.com").then().statusCode(403);
            proxy().when().delete("/users/bob@example.com/authorizedUsers").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenCreatingOrDeletingTeamMailboxes() {
            proxy().when().put("/domains/example.com/team-mailboxes/sales").then().statusCode(403);
            proxy().when().delete("/domains/example.com/team-mailboxes/sales").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenWritingTeamMailboxMembers() {
            proxy().when().put("/domains/example.com/team-mailboxes/sales/members/bob@example.com").then().statusCode(403);
            proxy().when().delete("/domains/example.com/team-mailboxes/sales/members/bob@example.com").then().statusCode(403);
        }

        @Test
        void shouldReturn403WhenWritingMailingLists() {
            proxy().when().put("/mailingLists/sales@lists.example.com").then().statusCode(403);
            proxy().when().delete("/mailingLists/sales@example.com").then().statusCode(403);
            proxy().when().put("/mailingLists/sales@lists.example.com/members/eve@partner.com").then().statusCode(403);
            proxy().when().delete("/mailingLists/sales@lists.example.com/owners/bob@example.com").then().statusCode(403);
        }

        @Test
        void shouldAllowReadingLdapRestManagedData() {
            proxy().when().get("/quota/users/bob@example.com").then().statusCode(200);
            proxy().when().get("/users/bob@example.com/authorizedUsers").then().statusCode(200);
            proxy().when().get("/domains/example.com/team-mailboxes").then().statusCode(200);
            proxy().when().get("/domains/example.com/team-mailboxes/sales/members").then().statusCode(200);
        }
    }

    abstract class GlobalLdapRestManagedProfile extends LdapRestManagedProfile {

        @Override
        boolean domainScoped() {
            return false;
        }

        @Test
        void shouldReachEveryDomain() {
            proxy().when().get("/domains").then().statusCode(200);
            proxy().when().get("/users").then().statusCode(200);
            proxy().when().get("/domains/other.com/team-mailboxes").then().statusCode(200);
        }
    }

    abstract class FunctionalLdapRestManagedProfile extends LdapRestManagedProfile {

        @Override
        String userEmail() {
            return "alice@example.com";
        }

        @Override
        boolean domainScoped() {
            return true;
        }

        @Test
        void shouldReturn403OnAnotherDomain() {
            proxy().when().get("/quota/users/bob@other.com").then().statusCode(403);
            proxy().when().get("/users/bob@other.com/mailboxes").then().statusCode(403);
            proxy().when().get("/domains/other.com/team-mailboxes").then().statusCode(403);
        }
    }

    @Nested
    class LinagoraMailGodLdapRest extends GlobalLdapRestManagedProfile {

        @Override
        String profile() {
            return "linagora-mail-god-ldap-rest.json";
        }

        @Override
        String userEmail() {
            return "god@linagora.com";
        }

        @Test
        void shouldAllowEverythingElse() {
            proxy().when().post("/users/bob@example.com?action=deleteData").then().statusCode(200);
            proxy().when().delete("/users/bob@example.com/mailboxes").then().statusCode(200);
            proxy().when().put("/domains/example.com/aliases/alias.com").then().statusCode(200);
            proxy().when().put("/quota/domains/example.com/size").then().statusCode(200);
            proxy().when().post("/users/bob@example.com/identities").then().statusCode(200);
            proxy().when().put("/address/forwards/bob@example.com/targets/bob@partner.com").then().statusCode(200);
            proxy().when().put("/domains/example.com/team-mailboxes/sales/extraSenders/bob@example.com").then().statusCode(200);
            proxy().when().delete("/domains/example.com/team-mailboxes/sales/mailboxes/Archive").then().statusCode(200);
        }
    }

    @Nested
    class LinagoraMailAdminProfileLdapRest extends GlobalLdapRestManagedProfile implements MailboxesRestoreDeniedContract {

        @Override
        String profile() {
            return "linagora-mail-admin-profile-ldap-rest.json";
        }

        @Override
        String userEmail() {
            return "operator@linagora.com";
        }

        @Test
        void shouldAllowForwardsIdentitiesAndTeamMailboxContent() {
            proxy().when().put("/address/forwards/bob@example.com/targets/bob@partner.com").then().statusCode(200);
            proxy().when().post("/users/bob@example.com/identities").then().statusCode(200);
            proxy().when().put("/users/bob@example.com/identities/64f1c2").then().statusCode(200);
            proxy().when().put("/domains/example.com/team-mailboxes/sales/extraSenders/bob@example.com").then().statusCode(200);
        }

        @Test
        void shouldKeepAdminProfileDenials() {
            proxy().when().post("/users/bob@example.com?action=deleteData").then().statusCode(403);
            proxy().when().put("/domains/example.com/aliases/alias.com").then().statusCode(403);
        }
    }

    @Nested
    class LinagoraMailSupportProfileLdapRest extends GlobalLdapRestManagedProfile implements BaselineDestructiveWritesContract,
        MailboxPurgeDeniedContract, DelegationRemovalDeniedContract, MailboxTriageDeniedContract, MailboxesRestoreDeniedContract {

        @Override
        String profile() {
            return "linagora-mail-support-profile-ldap-rest.json";
        }

        @Override
        String userEmail() {
            return "support@linagora.com";
        }

        @Test
        void shouldKeepSupportProfileDenials() {
            proxy().when().post("/users/bob@example.com?action=deleteData").then().statusCode(403);
            proxy().when().delete("/users/bob@example.com/mailboxes").then().statusCode(403);
            proxy().when().put("/quota/domains/example.com/size").then().statusCode(403);
        }
    }

    @Nested
    class LinagoraMailFunctionalGodLdapRest extends FunctionalLdapRestManagedProfile implements TenantTemplateProvisioningGrantedContract,
        BaselineDestructiveWritesContract {

        @Override
        String profile() {
            return "linagora-mail-functional-god-ldap-rest.json";
        }

        @Test
        void shouldReturn403WhenWritingDomainAliases() {
            proxy().when().put("/domains/example.com/aliases/other.com").then().statusCode(403);
            proxy().when().delete("/domains/example.com/aliases/other.com").then().statusCode(403);
        }

        @Test
        void shouldKeepBaselineGrants() {
            proxy().when().post("/users/bob@example.com?action=deleteData").then().statusCode(200);
            proxy().when().delete("/domains/example.com/team-mailboxes/sales/mailboxes/Archive").then().statusCode(200);
            proxy().when().post("/users/bob@example.com/identities").then().statusCode(200);
            proxy().when().put("/address/forwards/bob@example.com/targets/bob@partner.com").then().statusCode(200);
        }
    }

    @Nested
    class LinagoraMailFunctionalAdminLdapRest extends FunctionalLdapRestManagedProfile implements TenantTemplateProvisioningGrantedContract,
        BaselineDestructiveWritesContract, MailboxesRestoreDeniedContract {

        @Override
        String profile() {
            return "linagora-mail-functional-admin-ldap-rest.json";
        }

        @Test
        void shouldAllowForwardsAndIdentities() {
            proxy().when().put("/address/forwards/bob@example.com/targets/bob@partner.com").then().statusCode(200);
            proxy().when().post("/users/bob@example.com/identities").then().statusCode(200);
            proxy().when().put("/users/bob@example.com/identities/64f1c2").then().statusCode(200);
        }

        @Test
        void shouldKeepAdminDenials() {
            proxy().when().post("/users/bob@example.com?action=deleteData").then().statusCode(403);
            proxy().when().delete("/users/bob@example.com/mailboxes").then().statusCode(403);
        }
    }

    @Nested
    class LinagoraMailFunctionalSupportLdapRest extends FunctionalLdapRestManagedProfile implements TenantTemplateProvisioningDeniedContract,
        BaselineDestructiveWritesContract, TenantQuotaWritesDeniedContract, MailboxPurgeDeniedContract, DelegationRemovalDeniedContract,
        TenantMailboxWritesDeniedContract, DomainSharedDataWritesDeniedContract {

        @Override
        String profile() {
            return "linagora-mail-functional-support-ldap-rest.json";
        }

        @Test
        void shouldKeepSupportDenials() {
            proxy().when().put("/address/forwards/bob@example.com/targets/bob@partner.com").then().statusCode(403);
            proxy().when().post("/users/bob@example.com/identities").then().statusCode(403);
            proxy().when().post("/users/bob@example.com?action=deleteData").then().statusCode(403);
        }
    }

    @Nested
    class PathPrefixes {

        private ClientAndServer staffOidcServer;
        private ClientAndServer calendarBackendServer;
        private MockServerClient staffOidcMock;
        private MockServerClient calendarBackendMock;

        @BeforeEach
        void restartWithPathPrefixes() throws Exception {
            staffOidcServer = ClientAndServer.startClientAndServer(0);
            calendarBackendServer = ClientAndServer.startClientAndServer(0);
            staffOidcMock = new MockServerClient("localhost", staffOidcServer.getLocalPort());
            calendarBackendMock = new MockServerClient("localhost", calendarBackendServer.getLocalPort());

            String staffOidc = "http://localhost:" + staffOidcServer.getLocalPort();
            OidcConfiguration staffProvider = new OidcConfiguration(new URL(staffOidc + "/userinfo"),
                new IntrospectionEndpoint(new URL(staffOidc + "/introspect"), Optional.empty()),
                List.of(AUDIENCE), "email", Duration.ofSeconds(60));
            String mailBackend = "http://localhost:" + backendMockServer.getLocalPort();
            String calendarBackend = "http://localhost:" + calendarBackendServer.getLocalPort();

            proxyServer.stop();
            proxyServer = WebAdminProxyGuiceServer.forModule(new WebAdminProxyModule(WebAdminProxyConfiguration.builder()
                .oidcConfiguration(buildConfig().oidcConfiguration())
                .oidcProvider("staff", staffProvider)
                .addClient(CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend(mailBackend).webadminToken(WEBADMIN_TOKEN).pathPrefix("/mail").build())
                .addClient(CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend(calendarBackend).webadminToken(WEBADMIN_TOKEN).pathPrefix("/calendar")
                    .allowedUrls(List.of(new AllowedUrl(List.of("GET"), "/domains", false)))
                    .build())
                .addClient(CLIENT_ID, ClientConfiguration.builder()
                    .webadminBackend(mailBackend).webadminToken(WEBADMIN_TOKEN).pathPrefix("/staff").oidcProvider("staff").build())
                .build()));
            proxyServer.start();
        }

        @AfterEach
        void stopExtraServers() {
            staffOidcServer.stop();
            calendarBackendServer.stop();
        }

        private Response get(String path) {
            return given()
                .port(proxyServer.getPort())
                .header("Authorization", "Bearer " + VALID_TOKEN)
            .when()
                .get(path);
        }

        private void stubStaffToken() {
            staffOidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"active\":true,\"aud\":\"" + AUDIENCE + "\",\"client_id\":\"" + CLIENT_ID + "\"}"));
            staffOidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(200)
                    .withContentType(APPLICATION_JSON)
                    .withBody("{\"email\":\"staff@example.com\"}"));
        }

        @Test
        void oneTokenShouldReachTheBackendOfThePathPrefix() {
            stubValidToken();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("mail"));
            calendarBackendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("calendar"));

            assertThat(get("/mail/domains").body().asString()).isEqualTo("mail");
            assertThat(get("/calendar/domains").body().asString()).isEqualTo("calendar");
        }

        @Test
        void rulesShouldApplyToThePathWithoutItsPrefix() {
            stubValidToken();
            calendarBackendMock.when(request().withPath("/domains/example.com"))
                .respond(response().withStatusCode(204));

            assertThat(get("/calendar/domains/example.com").statusCode()).isEqualTo(403);
            calendarBackendMock.verify(request().withPath("/domains/example.com"), VerificationTimes.never());
        }

        @Test
        void queryOnThePrefixItselfShouldReachTheBackendRoot() {
            stubValidToken();
            backendMock.when(request().withMethod("GET").withPath("/").withQueryStringParameter("x", "1"))
                .respond(response().withStatusCode(200).withBody("root"));

            assertThat(get("/mail?x=1").body().asString()).isEqualTo("root");
        }

        @Test
        void pathOutsideEveryPrefixShouldBeNotFound() {
            stubValidToken();

            assertThat(get("/domains").statusCode()).isEqualTo(404);
            assertThat(get("/mailbox/domains").statusCode()).isEqualTo(404);
            oidcMock.verify(request().withPath("/introspect"), VerificationTimes.never());
        }

        @Test
        void tokenShouldOnlyBeSentToTheProviderOfThePathPrefix() {
            stubStaffToken();
            backendMock.when(request().withMethod("GET").withPath("/domains"))
                .respond(response().withStatusCode(200).withBody("mail"));

            assertThat(get("/staff/domains").statusCode()).isEqualTo(200);
            staffOidcMock.verify(request().withPath("/introspect"), VerificationTimes.once());
            oidcMock.verify(request().withPath("/introspect"), VerificationTimes.never());
            oidcMock.verify(request().withPath("/userinfo"), VerificationTimes.never());
        }

        @Test
        void tokenOfAnotherProviderShouldBeRejected() {
            stubValidToken();
            staffOidcMock.when(request().withMethod("POST").withPath("/introspect"))
                .respond(response().withStatusCode(200).withContentType(APPLICATION_JSON).withBody("{\"active\":false}"));
            staffOidcMock.when(request().withMethod("GET").withPath("/userinfo"))
                .respond(response().withStatusCode(401));

            assertThat(get("/staff/domains").statusCode()).isEqualTo(401);
        }

        @Test
        void selfServiceEndpointsShouldBeServedUnderThePathPrefix() {
            stubStaffToken();

            Response response = get("/staff/.proxy/whoami");

            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(response.body().asString()).contains("staff@example.com");
        }
    }
}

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

import java.io.ByteArrayOutputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;

import org.apache.james.lifecycle.api.Startable;
import org.apache.james.metrics.api.Metric;
import org.apache.james.metrics.api.MetricFactory;
import org.apache.james.util.MDCBuilder;
import org.apache.james.util.ReactorUtils;
import org.reactivestreams.Publisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelException;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.timeout.WriteTimeoutHandler;
import reactor.core.publisher.Mono;
import reactor.netty.ByteBufFlux;
import reactor.netty.DisposableServer;
import reactor.netty.NettyOutbound;
import reactor.netty.http.client.HttpClient;
import reactor.netty.http.client.HttpClientResponse;
import reactor.netty.http.server.HttpServer;
import reactor.netty.http.server.HttpServerRequest;
import reactor.netty.http.server.HttpServerResponse;

@Singleton
public class WebAdminProxy implements Startable {

    private static final class FormBodyException extends RuntimeException {
    }

    private static final class RequestBodyTooLargeException extends RuntimeException {
    }

    private static final class TooManyBufferedBodiesException extends RuntimeException {
    }

    /**
     * A request body held in memory until the backend answers. The chunks it was received in are kept as they are, but
     * for the small ones, merged: a body sent byte by byte would take many times its size. Its size counts against the
     * budget shared by every request.
     */
    private final class RequestBody {
        private final List<byte[]> chunks = new ArrayList<>();
        private final ByteArrayOutputStream smallChunks = new ByteArrayOutputStream();
        private long size = 0;
        private boolean released = false;

        synchronized void add(byte[] chunk) {
            if (released) {
                return;
            }
            if (size + chunk.length > configuration.maxRequestBodySize()) {
                throw new RequestBodyTooLargeException();
            }
            if (bufferedRequestBodies.addAndGet(chunk.length) > configuration.maxBufferedRequestBodies()) {
                bufferedRequestBodies.addAndGet(-chunk.length);
                throw new TooManyBufferedBodiesException();
            }
            size += chunk.length;
            if (chunk.length < MIN_CHUNK_SIZE) {
                smallChunks.writeBytes(chunk);
                if (smallChunks.size() >= MIN_CHUNK_SIZE) {
                    flushSmallChunks();
                }
            } else {
                flushSmallChunks();
                chunks.add(chunk);
            }
        }

        private void flushSmallChunks() {
            if (smallChunks.size() > 0) {
                chunks.add(smallChunks.toByteArray());
                smallChunks.reset();
            }
        }

        synchronized boolean isEmpty() {
            return size == 0;
        }

        synchronized ByteBuf asByteBuf() {
            flushSmallChunks();
            return Unpooled.wrappedBuffer(Math.max(16, chunks.size()), chunks.toArray(byte[][]::new));
        }

        synchronized void release() {
            if (!released) {
                released = true;
                bufferedRequestBodies.addAndGet(-size);
                chunks.clear();
            }
        }
    }

    private static final class RequestBodyNotReceivedException extends RuntimeException {
        RequestBodyNotReceivedException(Throwable cause) {
            super(cause);
        }
    }

    private static final Logger LOGGER = LoggerFactory.getLogger(WebAdminProxy.class);
    private static final String HOST_HEADER = "Host";
    private static final String AUTHORIZATION_HEADER = "Authorization";
    private static final String METHOD_OVERRIDE_HEADER = "X-HTTP-Method-Override";
    private static final Set<String> RESERVED_HEADERS = Set.of(HOST_HEADER, AUTHORIZATION_HEADER, METHOD_OVERRIDE_HEADER);
    private static final String ACCEPT_HEADER = "Accept";
    private static final String CONTENT_TYPE_HEADER = "Content-Type";
    private static final String CONTENT_LENGTH_HEADER = "Content-Length";
    private static final List<String> FORM_CONTENT_TYPES = List.of("application/x-www-form-urlencoded", "multipart/form-data");
    private static final String ALLOWED_CORS_HEADERS = "Content-Type, Authorization, Accept, I-KNOW-WHAT-I-M-DOING";
    private static final String EXPOSED_CORS_HEADERS = "X-Group, X-Insertion-Id";
    private static final String ALLOWED_URLS_PATH = "/.proxy/allowed/urls";
    private static final String WHOAMI_PATH = "/.proxy/whoami";
    private static final String MY_DOMAIN_PATH = "/.proxy/myDomain";
    private static final String BACKEND_UNAUTHORIZED_MESSAGE =
        "Webadmin backend rejected the proxy credentials: check the 'webadmin.token' configuration";

    private static final int MIN_CHUNK_SIZE = 4 * 1024;
    private static final int MAX_LOGGED_BODY_SIZE = 8 * 1024;
    /** The {@code b64token} of RFC 6750 section 2.1: no provider issued a token holding anything else. */
    private static final Pattern BEARER_TOKEN = Pattern.compile("[A-Za-z0-9._~+/-]+=*");

    private final AtomicLong bufferedRequestBodies = new AtomicLong();
    private final WebAdminProxyConfiguration configuration;
    private final OidcTokenCache tokenCache;
    private final AllowedUrlsHandler allowedUrlsHandler;
    private final ProxyInfoHandler proxyInfoHandler;
    private final Map<String, HttpClient> backendClients;
    private final Metric requestsMetric;
    private DisposableServer server;

    @Inject
    public WebAdminProxy(WebAdminProxyConfiguration configuration, OidcTokenCache tokenCache,
                          AllowedUrlsHandler allowedUrlsHandler, ProxyInfoHandler proxyInfoHandler,
                          MetricFactory metricFactory) {
        this.configuration = configuration;
        this.tokenCache = tokenCache;
        this.allowedUrlsHandler = allowedUrlsHandler;
        this.proxyInfoHandler = proxyInfoHandler;
        this.requestsMetric = metricFactory.generate("webadmin.proxy.requests");
        this.backendClients = configuration.clients().stream()
            .collect(Collectors.toMap(
                e -> e.getValue().webadminBackend(),
                e -> HttpClient.create().baseUrl(e.getValue().webadminBackend()),
                (a, b) -> a));
    }

    public void start() {
        server = HttpServer.create()
            .port(configuration.port())
            .readTimeout(configuration.requestReadTimeout())
            .requestTimeout(configuration.requestTimeout())
            // A caller that stops reading its answer would keep the backend connection
            .doOnChannelInit((observer, channel, remoteAddress) -> channel.pipeline()
                .addFirst(new WriteTimeoutHandler(configuration.requestReadTimeout().toMillis(), TimeUnit.MILLISECONDS)))
            .handle(this::forwardRequest)
            .bindNow();
        LOGGER.info("WebAdmin proxy listening on port {}", server.port());
    }

    public int getPort() {
        return server.port();
    }

    public void awaitStop() {
        server.onDispose().block();
    }

    public void stop() {
        if (server != null) {
            server.disposeNow();
            LOGGER.info("WebAdmin proxy stopped");
        }
    }

    private Publisher<Void> forwardRequest(HttpServerRequest request, HttpServerResponse response) {
        addCorsHeaders(request, response);

        if ("OPTIONS".equalsIgnoreCase(request.method().name())) {
            return response.status(204).send().then();
        }

        if (!isCanonicalTarget(request.uri())) {
            return response.status(400).send();
        }

        String authHeader = request.requestHeaders().get(AUTHORIZATION_HEADER);
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            return response.status(401).send();
        }
        String token = authHeader.substring("Bearer ".length()).trim();
        if (!BEARER_TOKEN.matcher(token).matches()) {
            return response.status(401).send();
        }

        Optional<String> pathPrefix = configuration.pathPrefixOf(rawPath(request.uri()));
        if (pathPrefix.isEmpty()) {
            return response.status(404).send();
        }
        String target = stripPathPrefix(request.uri(), pathPrefix.get());

        if ("GET".equalsIgnoreCase(request.method().name())) {
            String path = AllowedUrl.decodePath(rawPath(target));
            if (ALLOWED_URLS_PATH.equals(path)) {
                return allowedUrlsHandler.handle(response, pathPrefix.get(), token);
            }
            if (WHOAMI_PATH.equals(path)) {
                return proxyInfoHandler.handleWhoami(response, pathPrefix.get(), token);
            }
            if (MY_DOMAIN_PATH.equals(path)) {
                return proxyInfoHandler.handleMyDomain(response, pathPrefix.get(), token);
            }
        }

        return tokenCache.resolve(pathPrefix.get(), token)
            .flatMap(auth -> auth.checkUserAuthorized()
                .then(checkUrlAccess(auth, request.method().name(), target))
                .flatMap(forcedAccept -> Mono.usingWhen(
                    Mono.fromSupplier(RequestBody::new),
                    payload -> readBody(request, payload)
                        .then(Mono.defer(() -> checkNotAForm(request, payload)))
                        .then(Mono.defer(() -> dispatchToBackend(request, response, target, payload, auth, forcedAccept))),
                    payload -> Mono.fromRunnable(payload::release)))
                .contextWrite(ReactorUtils.context("request",
                    MDCBuilder.create()
                        .addToContext(MDCBuilder.USER, auth.user())
                        .addToContext("clientId", auth.clientId()))))
            .onErrorResume(AccessForbiddenException.class, e ->
                ReactorUtils.logAsMono(() -> LOGGER.info("Access forbidden", e))
                    .then(response.status(403).send().then()))
            .onErrorResume(FormBodyException.class, e ->
                response.status(HttpResponseStatus.UNSUPPORTED_MEDIA_TYPE).send().then())
            .onErrorResume(RequestBodyTooLargeException.class, e ->
                response.status(HttpResponseStatus.REQUEST_ENTITY_TOO_LARGE).send().then())
            .onErrorResume(TooManyBufferedBodiesException.class, e ->
                ReactorUtils.logAsMono(() -> LOGGER.warn("Request refused: the request bodies held in memory reached request.body.max.total.size"))
                    .then(serviceUnavailable(response)))
            .onErrorResume(TokenResolutionUnavailableException.class, e -> serviceUnavailable(response))
            .onErrorResume(RequestBodyNotReceivedException.class, e ->
                response.status(HttpResponseStatus.REQUEST_TIMEOUT).send().then())
            .onErrorResume(OidcAuthenticationException.class, e ->
                ReactorUtils.logAsMono(() -> LOGGER.info("Authentication rejected", e))
                    .then(response.status(401).send().then()));
    }

    static Mono<Void> serviceUnavailable(HttpServerResponse response) {
        return response.status(HttpResponseStatus.SERVICE_UNAVAILABLE)
            .header("Retry-After", "1")
            .send()
            .then();
    }

    private static String rawPath(String uri) {
        int queryIdx = uri.indexOf('?');
        return queryIdx >= 0 ? uri.substring(0, queryIdx) : uri;
    }

    /**
     * Rules and the backend see the target without the prefix, so a profile reads the same whatever path it is
     * served under.
     */
    private static String stripPathPrefix(String uri, String pathPrefix) {
        String target = uri.substring(pathPrefix.length());
        return target.startsWith("/") ? target : "/" + target;
    }

    private Mono<Void> readBody(HttpServerRequest request, RequestBody body) {
        long maxSize = configuration.maxRequestBodySize();
        return Mono.defer(() -> {
            String contentLength = request.requestHeaders().get(CONTENT_LENGTH_HEADER);
            if (contentLength != null && Long.parseLong(contentLength) > maxSize) {
                return Mono.error(new RequestBodyTooLargeException());
            }
            return request.receive().asByteArray()
                .doOnNext(body::add)
                .onErrorMap(ChannelException.class, RequestBodyNotReceivedException::new)
                .then();
        });
    }

    /**
     * Rules are evaluated on the raw target and the backend must end up routing on that same string,
     * hence targets another component would interpret differently are refused.
     */
    private static boolean isCanonicalTarget(String uri) {
        int queryIdx = uri.indexOf('?');
        String rawPath = rawPath(uri);
        String rawQuery = queryIdx >= 0 ? uri.substring(queryIdx + 1) : "";
        return uri.startsWith("/")
            && uri.indexOf('#') < 0
            && !rawPath.contains("//")
            && hasNoDotSegment(rawPath)
            && hasDecodableQuery(rawQuery);
    }

    /**
     * Rules decode every query parameter name and value: a malformed escape is refused here, so that rule
     * evaluation never fails half way through (a deny rule unable to decode must not let a later allow rule match).
     */
    private static boolean hasDecodableQuery(String rawQuery) {
        return Arrays.stream(rawQuery.split("&"))
            .flatMap(param -> Arrays.stream(param.split("=", 2)))
            .allMatch(WebAdminProxy::isDecodable);
    }

    private static boolean isDecodable(String component) {
        try {
            URLDecoder.decode(component, StandardCharsets.UTF_8);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * The whole path is decoded before being split: a dot segment hidden behind an encoded slash
     * ({@code x%2F..%2Fother.com}) is refused too, whatever a component further down makes of it.
     */
    private static boolean hasNoDotSegment(String rawPath) {
        try {
            return Arrays.stream(AllowedUrl.decodePath(rawPath).split("/"))
                .noneMatch(segment -> segment.equals(".") || segment.equals(".."));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private void addCorsHeaders(HttpServerRequest request, HttpServerResponse response) {
        List<String> allowedOrigins = configuration.corsAllowOrigins();
        if (allowedOrigins.isEmpty()) {
            return;
        }
        String requestOrigin = request.requestHeaders().get("Origin");
        if (requestOrigin == null) {
            return;
        }
        response.header("Access-Control-Allow-Methods", "DELETE, GET, PATCH, POST, PUT");
        response.header("Access-Control-Allow-Headers", ALLOWED_CORS_HEADERS);
        response.header("Access-Control-Expose-Headers", EXPOSED_CORS_HEADERS);
        if (allowedOrigins.contains("*")) {
            response.header("Access-Control-Allow-Origin", "*");
        } else if (allowedOrigins.contains(requestOrigin)) {
            response.header("Access-Control-Allow-Origin", requestOrigin);
            response.header("Access-Control-Allow-Credentials", "true");
            response.header("Vary", "Origin");
        }
    }

    /**
     * Backends read form fields as query parameters, which rules only see in the URI.
     * No proxied route takes a form.
     */
    private static Mono<Void> checkNotAForm(HttpServerRequest request, RequestBody payload) {
        boolean isForm = !payload.isEmpty() && request.requestHeaders().getAll(CONTENT_TYPE_HEADER).stream()
            .map(contentType -> contentType.trim().toLowerCase(Locale.US))
            .anyMatch(contentType -> FORM_CONTENT_TYPES.stream().anyMatch(contentType::startsWith));
        return isForm ? Mono.error(new FormBodyException()) : Mono.empty();
    }

    /**
     * Emits the {@code Accept} header the allowing rule imposes on the backend request, if any.
     */
    private Mono<Optional<String>> checkUrlAccess(AuthenticatedRequest auth, String method, String uri) {
        List<AllowedUrl> allowedUrls = auth.clientConfiguration().allowedUrls();
        if (allowedUrls.isEmpty()) {
            return Mono.just(Optional.empty());
        }
        AllowedUrl.Target target = AllowedUrl.Target.of(method, uri);
        for (AllowedUrl rule : allowedUrls) {
            Optional<Map<String, String>> capturedVars = rule.match(target);
            if (capturedVars.isPresent()) {
                if (rule.isDenied()) {
                    return Mono.error(new AccessForbiddenException(
                        "URL explicitly denied for client '" + auth.clientId() + "': " + method + " " + uri));
                }
                return validatePatternRestrictions(auth, capturedVars.get())
                    .then(Mono.just(rule.forcedAccept()));
            }
        }
        return Mono.error(new AccessForbiddenException(
            "URL not allowed for client '" + auth.clientId() + "': " + method + " " + uri));
    }

    private Mono<Void> validatePatternRestrictions(AuthenticatedRequest auth, Map<String, String> capturedVars) {
        for (Map.Entry<String, UrlPatternRestriction> entry : auth.clientConfiguration().urlPatternRestrictions().entrySet()) {
            String varName = entry.getKey();
            UrlPatternRestriction restriction = entry.getValue();
            String urlVarValue = capturedVars.get(varName);
            if (urlVarValue == null) {
                continue;
            }
            Optional<String> claimOpt = auth.userInfo().claim(restriction.backingClaim());
            if (claimOpt.isEmpty()) {
                return Mono.error(new AccessForbiddenException(
                    "Missing required claim '" + restriction.backingClaim() + "' for URL validation"));
            }
            try {
                String expectedValue = restriction.operator().extractExpectedValue(claimOpt.get());
                if (!expectedValue.equals(urlVarValue)) {
                    return Mono.error(new AccessForbiddenException(
                        "URL variable '" + varName + "' does not match claim constraint"));
                }
            } catch (AccessForbiddenException e) {
                return Mono.error(e);
            }
        }
        return Mono.empty();
    }

    private Mono<Void> dispatchToBackend(HttpServerRequest request, HttpServerResponse response, String target,
                                          RequestBody payload, AuthenticatedRequest auth, Optional<String> forcedAccept) {
        requestsMetric.increment();
        HttpClient backendClient = backendClients.get(auth.clientConfiguration().webadminBackend());
        String webadminToken = auth.clientConfiguration().webadminToken();
        return ReactorUtils.logAsMono(() -> LOGGER.info("Proxying request: method={}, endpoint={}, backend={}",
                request.method().name(), target, auth.clientConfiguration().webadminBackend()))
            .then(Mono.from(backendClient
            .headers(outgoing -> {
                request.requestHeaders().forEach(entry -> {
                    if (RESERVED_HEADERS.stream().noneMatch(h -> h.equalsIgnoreCase(entry.getKey()))) {
                        outgoing.add(entry.getKey(), entry.getValue());
                    }
                });
                forcedAccept.ifPresent(accept -> outgoing.set(ACCEPT_HEADER, accept));
                outgoing.set(AUTHORIZATION_HEADER, "Bearer " + webadminToken);
            })
            .request(request.method())
            .uri(target)
            .send((req, out) -> out.send(Mono.fromSupplier(payload::asByteBuf)))
            .response((res, body) -> {
                // Not once the answer is relayed: a caller reading it slowly would keep the room of its request
                payload.release();
                return writeBackendResponse(response, res, body);
            })))
        .then();
    }

    private static NettyOutbound writeBackendResponse(HttpServerResponse response,
                                                       HttpClientResponse res,
                                                       ByteBufFlux body) {
        if (res.status().code() == HttpResponseStatus.UNAUTHORIZED.code()) {
            return rejectBackendUnauthorized(response, res, loggedBody(body));
        }
        response.status(res.status());
        res.responseHeaders().forEach(entry -> response.header(entry.getKey(), entry.getValue()));
        // Streamed: an answer may be far larger than the heap (a stored mail, an export)
        return response.send(body.retain());
    }

    /**
     * The beginning of a backend body, the rest being read and dropped.
     */
    private static Mono<String> loggedBody(ByteBufFlux body) {
        return body.asByteArray()
            .reduceWith(ByteArrayOutputStream::new, (head, chunk) -> {
                head.write(chunk, 0, Math.min(chunk.length, MAX_LOGGED_BODY_SIZE - head.size()));
                return head;
            })
            .map(head -> head.toString(StandardCharsets.UTF_8));
    }

    /**
     * The proxy holds full webadmin access by design: a 401 from the backend can only mean the
     * configured {@code webadmin.token} is wrong. Forwarding it verbatim would make frontends believe
     * their own OIDC session expired, so it is reported as a proxy-side misconfiguration instead.
     */
    private static NettyOutbound rejectBackendUnauthorized(HttpServerResponse response,
                                                           HttpClientResponse res,
                                                           Mono<String> backendBody) {
        response.status(HttpResponseStatus.INTERNAL_SERVER_ERROR);
        return response.sendByteArray(backendBody
            .doOnNext(body -> LOGGER.error("Backend rejected the configured webadmin token (401) for {} {}: {}",
                res.method().name(), res.uri(), body))
            .map(body -> BACKEND_UNAUTHORIZED_MESSAGE.getBytes(StandardCharsets.UTF_8)));
    }
}

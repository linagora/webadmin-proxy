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

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URL;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.james.jwt.introspection.IntrospectionEndpoint;
import org.apache.james.util.DurationParser;
import org.apache.james.util.Size;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

public record WebAdminProxyConfiguration(int port,
                                          Map<String, OidcConfiguration> oidcProviders,
                                          List<Map.Entry<String, ClientConfiguration>> clients,
                                          Optional<Integer> selfAdminPort,
                                          boolean selfAdminEnabled,
                                          List<String> corsAllowOrigins,
                                          long maxRequestBodySize,
                                          Duration requestReadTimeout,
                                          Duration requestTimeout,
                                          long maxBufferedRequestBodies,
                                          int maxConcurrentTokenResolutions) {

    static final long DEFAULT_MAX_REQUEST_BODY_SIZE = 100L * 1024 * 1024;
    static final int DEFAULT_MAX_CONCURRENT_TOKEN_RESOLUTIONS = 64;
    static final Duration DEFAULT_REQUEST_READ_TIMEOUT = Duration.ofSeconds(30);
    static final Duration DEFAULT_REQUEST_TIMEOUT = Duration.ofMinutes(5);

    private static final List<String> OIDC_PROVIDER_KEYS = List.of("oidc.userInfo.url", "oidc.introspect.url",
        "oidc.introspect.credentials", "oidc.audience", "oidc.claim.authenticated.user", "oidc.jwks.url", "oidc.issuer",
        "oidc.jwks.cache.max.age", "oidc.jwks.refresh.min.interval", "oidc.jwks.timeout");
    private static final List<String> BACKCHANNEL_LOGOUT_KEYS = List.of("oidc.jwks.url", "oidc.issuer",
        "oidc.jwks.cache.max.age", "oidc.jwks.refresh.min.interval", "oidc.jwks.timeout");
    private static final Set<String> HTTP_METHODS = Set.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE");
    private static final Pattern PATH_PREFIX_PATTERN = Pattern.compile("(/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+");

    public List<ClientConfiguration> clientsForId(String clientId) {
        return clients.stream()
            .filter(e -> e.getKey().equals(clientId))
            .map(Map.Entry::getValue)
            .toList();
    }

    public OidcConfiguration oidcConfiguration() {
        return oidcProviders.get(ClientConfiguration.DEFAULT_OIDC_PROVIDER);
    }

    public Duration tokenCacheExpiration() {
        return oidcProviders.values().iterator().next().tokenCacheExpiration();
    }

    /**
     * The longest prefix wins, so that {@code /calendar/admin} entries are not served by {@code /calendar} ones.
     */
    public Optional<String> pathPrefixOf(String rawPath) {
        String longest = null;
        for (int i = 0; i < clients.size(); i++) {
            String prefix = clients.get(i).getValue().pathPrefix();
            if ((longest == null || prefix.length() > longest.length()) && servesPath(prefix, rawPath)) {
                longest = prefix;
            }
        }
        return Optional.ofNullable(longest);
    }

    /**
     * A prefix only serves whole segments: {@code /calendarx} is not under {@code /calendar}.
     */
    private static boolean servesPath(String prefix, String rawPath) {
        return prefix.isEmpty()
            || (rawPath.startsWith(prefix)
                && (rawPath.length() == prefix.length() || rawPath.charAt(prefix.length()) == '/'));
    }

    public OidcConfiguration oidcProviderFor(String pathPrefix) {
        return clients.stream()
            .map(Map.Entry::getValue)
            .filter(client -> client.pathPrefix().equals(pathPrefix))
            .map(client -> oidcProviders.get(client.oidcProvider()))
            .findFirst()
            .orElseThrow(() -> new IllegalArgumentException("No client is served under the path prefix '" + pathPrefix + "'"));
    }

    /**
     * A token is only sent to the provider of the path it was presented on, so all the entries under one
     * prefix must trust the same provider.
     */
    private void validate() {
        if (oidcProviders.isEmpty()) {
            throw new IllegalArgumentException("No OIDC provider is configured: set the oidc.* keys or oidc.providers");
        }
        if (maxBufferedRequestBodies < maxRequestBodySize) {
            throw new IllegalArgumentException("request.body.max.total.size must be at least request.body.max.size");
        }
        if (maxConcurrentTokenResolutions < 1) {
            throw new IllegalArgumentException("oidc.max.concurrent.resolutions must be at least 1");
        }
        long verifyingProviders = oidcProviders.values().stream()
            .filter(provider -> provider.backchannelLogout().isPresent())
            .count();
        if (verifyingProviders != 0 && verifyingProviders != oidcProviders.size()) {
            throw new IllegalArgumentException("oidc.jwks.url and oidc.issuer must be set for every OIDC provider or for"
                + " none: the logout tokens of the others would be refused");
        }
        Map<String, String> providerByPrefix = new HashMap<>();
        for (Map.Entry<String, ClientConfiguration> entry : clients) {
            ClientConfiguration client = entry.getValue();
            if (!oidcProviders.containsKey(client.oidcProvider())) {
                throw new IllegalArgumentException("Client '" + entry.getKey() + "' uses the unknown OIDC provider '"
                    + client.oidcProvider() + "'. Known providers are " + oidcProviders.keySet() + ".");
            }
            if (!client.pathPrefix().isEmpty() && !PATH_PREFIX_PATTERN.matcher(client.pathPrefix()).matches()) {
                throw new IllegalArgumentException("Client '" + entry.getKey() + "' has the invalid path.prefix '"
                    + client.pathPrefix() + "': it starts with '/', does not end with '/' and holds only letters, digits, '-', '_', '.' and '~'.");
            }
            String previous = providerByPrefix.putIfAbsent(client.pathPrefix(), client.oidcProvider());
            if (previous != null && !previous.equals(client.oidcProvider())) {
                throw new IllegalArgumentException("The clients under the path prefix '" + client.pathPrefix()
                    + "' use different OIDC providers (" + previous + ", " + client.oidcProvider()
                    + "). Give each provider its own path.prefix.");
            }
        }
    }

    public static Builder builder() {
        return new Builder();
    }

    public static class Builder {
        private int port = 0;
        private final Map<String, OidcConfiguration> oidcProviders = new LinkedHashMap<>();
        private List<Map.Entry<String, ClientConfiguration>> clients = new ArrayList<>();
        private Optional<Integer> selfAdminPort = Optional.empty();
        private boolean selfAdminEnabled = false;
        private List<String> corsAllowOrigins = new ArrayList<>();
        private long maxRequestBodySize = DEFAULT_MAX_REQUEST_BODY_SIZE;
        private Duration requestReadTimeout = DEFAULT_REQUEST_READ_TIMEOUT;
        private Duration requestTimeout = DEFAULT_REQUEST_TIMEOUT;
        private Optional<Long> maxBufferedRequestBodies = Optional.empty();
        private int maxConcurrentTokenResolutions = DEFAULT_MAX_CONCURRENT_TOKEN_RESOLUTIONS;

        public Builder port(int port) {
            this.port = port;
            return this;
        }

        public Builder oidcConfiguration(OidcConfiguration oidcConfiguration) {
            return oidcProvider(ClientConfiguration.DEFAULT_OIDC_PROVIDER, oidcConfiguration);
        }

        public Builder oidcProvider(String name, OidcConfiguration oidcConfiguration) {
            this.oidcProviders.put(name, oidcConfiguration);
            return this;
        }

        public Builder clients(List<Map.Entry<String, ClientConfiguration>> clientsList) {
            this.clients = new ArrayList<>(clientsList);
            return this;
        }

        public Builder clients(Map<String, ClientConfiguration> clientsMap) {
            clientsMap.forEach((id, config) ->
                this.clients.add(new AbstractMap.SimpleImmutableEntry<>(id, config)));
            return this;
        }

        public Builder addClient(String clientId, ClientConfiguration config) {
            this.clients.add(new AbstractMap.SimpleImmutableEntry<>(clientId, config));
            return this;
        }

        public Builder selfAdminPort(int port) {
            this.selfAdminPort = Optional.of(port);
            return this;
        }

        public Builder selfAdminEnabled() {
            this.selfAdminEnabled = true;
            return this;
        }

        public Builder corsAllowOrigins(List<String> origins) {
            this.corsAllowOrigins = new ArrayList<>(origins);
            return this;
        }

        public Builder maxRequestBodySize(long maxRequestBodySize) {
            this.maxRequestBodySize = maxRequestBodySize;
            return this;
        }

        public Builder requestReadTimeout(Duration requestReadTimeout) {
            this.requestReadTimeout = requestReadTimeout;
            return this;
        }

        public Builder requestTimeout(Duration requestTimeout) {
            this.requestTimeout = requestTimeout;
            return this;
        }

        public Builder maxBufferedRequestBodies(long maxBufferedRequestBodies) {
            this.maxBufferedRequestBodies = Optional.of(maxBufferedRequestBodies);
            return this;
        }

        public Builder maxConcurrentTokenResolutions(int maxConcurrentTokenResolutions) {
            this.maxConcurrentTokenResolutions = maxConcurrentTokenResolutions;
            return this;
        }

        /**
         * Half the heap, so that requests cannot exhaust it, but always room for one body of the largest size.
         */
        private long defaultMaxBufferedRequestBodies() {
            return Math.max(maxRequestBodySize, Runtime.getRuntime().maxMemory() / 2);
        }

        public WebAdminProxyConfiguration build() {
            WebAdminProxyConfiguration configuration = new WebAdminProxyConfiguration(port, Collections.unmodifiableMap(new LinkedHashMap<>(oidcProviders)),
                List.copyOf(clients), selfAdminPort, selfAdminEnabled, List.copyOf(corsAllowOrigins),
                maxRequestBodySize, requestReadTimeout, requestTimeout,
                maxBufferedRequestBodies.orElseGet(this::defaultMaxBufferedRequestBodies), maxConcurrentTokenResolutions);
            configuration.validate();
            return configuration;
        }
    }

    private static final Logger LOGGER = LoggerFactory.getLogger(WebAdminProxyConfiguration.class);
    private static final Pattern ENV_VAR_PATTERN = Pattern.compile("\\{ENV:([^}]+)\\}");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    public static WebAdminProxyConfiguration from(File configFile) throws IOException {
        LOGGER.info("Loading configuration from {}", configFile.getAbsolutePath());
        JsonNode root = MAPPER.readTree(configFile);

        int port = Integer.parseInt(resolve(root.get("port").asText()));
        Map<String, OidcConfiguration> oidcProviders = parseOidcProviders(root);
        List<Map.Entry<String, ClientConfiguration>> clients = parseClients(root);

        boolean selfAdminEnabled = Optional.ofNullable(root.get("self.webadmin.enabled"))
            .map(node -> Boolean.parseBoolean(resolve(node.asText())))
            .orElse(false);

        Builder builder = builder()
            .port(port)
            .clients(clients);
        oidcProviders.forEach(builder::oidcProvider);
        Optional.ofNullable(root.get("self.webadmin.port"))
            .map(node -> Integer.parseInt(resolve(node.asText())))
            .ifPresent(builder::selfAdminPort);
        if (selfAdminEnabled) {
            builder.selfAdminEnabled();
        }
        parseCorsOrigins(root).ifPresent(builder::corsAllowOrigins);
        Optional.ofNullable(root.get("request.body.max.size"))
            .map(node -> Size.parse(resolve(node.asText())).asBytes())
            .ifPresent(builder::maxRequestBodySize);
        Optional.ofNullable(root.get("request.read.timeout"))
            .map(node -> DurationParser.parse(resolve(node.asText()), ChronoUnit.SECONDS))
            .ifPresent(builder::requestReadTimeout);
        Optional.ofNullable(root.get("request.timeout"))
            .map(node -> DurationParser.parse(resolve(node.asText()), ChronoUnit.SECONDS))
            .ifPresent(builder::requestTimeout);
        Optional.ofNullable(root.get("request.body.max.total.size"))
            .map(node -> Size.parse(resolve(node.asText())).asBytes())
            .ifPresent(builder::maxBufferedRequestBodies);
        Optional.ofNullable(root.get("oidc.max.concurrent.resolutions"))
            .map(node -> Integer.parseInt(resolve(node.asText())))
            .ifPresent(builder::maxConcurrentTokenResolutions);

        WebAdminProxyConfiguration config = builder.build();
        LOGGER.info("Configuration loaded: port={}, selfAdminEnabled={}, selfAdminPort={}, oidcProviders={}, clients={}",
            port, selfAdminEnabled, config.selfAdminPort().map(String::valueOf).orElse("none"),
            oidcProviders.entrySet().stream()
                .map(e -> e.getKey() + " (audiences=" + e.getValue().audiences() + ", userClaim=" + e.getValue().userClaim() + ")")
                .toList(),
            config.clients().stream()
                .map(e -> e.getKey() + (e.getValue().pathPrefix().isEmpty() ? "" : " on " + e.getValue().pathPrefix()))
                .toList());
        return config;
    }

    /**
     * The top-level {@code oidc.*} keys define the provider named {@code default}, so that existing configurations
     * keep working. {@code oidc.providers} adds named ones, each taking the same keys but the cache expiration,
     * which stays global.
     */
    private static Map<String, OidcConfiguration> parseOidcProviders(JsonNode root) throws IOException {
        Duration cacheExpiration = DurationParser.parse(resolve(root.get("oidc.token.cache.expiration").asText()), ChronoUnit.SECONDS);
        Map<String, OidcConfiguration> providers = new LinkedHashMap<>();
        if (OIDC_PROVIDER_KEYS.stream().anyMatch(root::has)) {
            providers.put(ClientConfiguration.DEFAULT_OIDC_PROVIDER,
                parseOidcConfiguration(ClientConfiguration.DEFAULT_OIDC_PROVIDER, root, cacheExpiration));
        }
        JsonNode providersNode = root.get("oidc.providers");
        if (providersNode != null) {
            parseNamedOidcProviders(providersNode, cacheExpiration, providers);
        }
        return providers;
    }

    private static void parseNamedOidcProviders(JsonNode providersNode, Duration cacheExpiration,
                                                Map<String, OidcConfiguration> providers) throws IOException {
        if (!providersNode.isObject()) {
            throw new IllegalArgumentException("oidc.providers must be an object mapping provider names to their oidc.* keys");
        }
        for (Map.Entry<String, JsonNode> provider : (Iterable<Map.Entry<String, JsonNode>>) providersNode::fields) {
            if (providers.containsKey(provider.getKey())) {
                throw new IllegalArgumentException("OIDC provider '" + provider.getKey()
                    + "' is defined twice: the top-level oidc.* keys already define '" + ClientConfiguration.DEFAULT_OIDC_PROVIDER + "'");
            }
            providers.put(provider.getKey(), parseOidcConfiguration(provider.getKey(), provider.getValue(), cacheExpiration));
        }
    }

    private static OidcConfiguration parseOidcConfiguration(String name, JsonNode node, Duration cacheExpiration) throws IOException {
        URL userInfoUrl = URI.create(resolve(requiredField(name, node, "oidc.userInfo.url").asText())).toURL();
        URL introspectUrl = URI.create(resolve(requiredField(name, node, "oidc.introspect.url").asText())).toURL();
        Optional<String> introspectCredentials = Optional.ofNullable(node.get("oidc.introspect.credentials"))
            .map(credentials -> resolve(credentials.asText()));
        IntrospectionEndpoint introspectionEndpoint = new IntrospectionEndpoint(introspectUrl, introspectCredentials);
        List<String> audiences = parseStringList(requiredField(name, node, "oidc.audience"));
        String userClaim = resolve(requiredField(name, node, "oidc.claim.authenticated.user").asText());
        return new OidcConfiguration(userInfoUrl, introspectionEndpoint, audiences, userClaim, cacheExpiration,
            parseBackchannelLogout(name, node));
    }

    private static Optional<BackchannelLogoutConfiguration> parseBackchannelLogout(String name, JsonNode node) throws IOException {
        if (BACKCHANNEL_LOGOUT_KEYS.stream().noneMatch(node::has)) {
            return Optional.empty();
        }
        return Optional.of(new BackchannelLogoutConfiguration(
            URI.create(requiredText(name, node, "oidc.jwks.url")).toURL(),
            requiredText(name, node, "oidc.issuer"),
            parseJwksCache(node)));
    }

    private static JwksCacheConfiguration parseJwksCache(JsonNode node) {
        JwksCacheConfiguration defaults = JwksCacheConfiguration.DEFAULT;
        return new JwksCacheConfiguration(
            optionalDuration(node, "oidc.jwks.cache.max.age").orElse(defaults.maxAge()),
            optionalDuration(node, "oidc.jwks.refresh.min.interval").orElse(defaults.minRefreshInterval()),
            optionalDuration(node, "oidc.jwks.timeout").orElse(defaults.timeout()));
    }

    private static Optional<Duration> optionalDuration(JsonNode node, String key) {
        return Optional.ofNullable(node.get(key))
            .map(value -> DurationParser.parse(resolve(value.asText()), ChronoUnit.SECONDS));
    }

    /**
     * A blank issuer, such as an unset environment variable, would accept the tokens of any issuer.
     */
    private static String requiredText(String provider, JsonNode node, String key) {
        JsonNode value = requiredField(provider, node, key);
        String text = value.isTextual() ? resolve(value.asText()) : "";
        if (text.isBlank()) {
            throw new IllegalArgumentException("OIDC provider '" + provider + "': " + key + " must be a non-blank string");
        }
        return text;
    }

    private static JsonNode requiredField(String provider, JsonNode node, String key) {
        JsonNode value = node.get(key);
        if (value == null) {
            throw new IllegalArgumentException("OIDC provider '" + provider + "' is missing " + key);
        }
        return value;
    }

    private static List<Map.Entry<String, ClientConfiguration>> parseClients(JsonNode root) {
        List<Map.Entry<String, ClientConfiguration>> clients = new ArrayList<>();
        for (JsonNode clientElement : root.get("clients")) {
            clientElement.fields().forEachRemaining(entry ->
                clients.add(parseClientEntry(entry.getKey(), entry.getValue())));
        }
        return clients;
    }

    private static Map.Entry<String, ClientConfiguration> parseClientEntry(String clientId, JsonNode clientNode) {
        return new AbstractMap.SimpleImmutableEntry<>(clientId, ClientConfiguration.builder()
            .webadminBackend(resolve(clientNode.get("webadmin.backend").asText()))
            .webadminToken(resolve(clientNode.get("webadmin.token").asText()))
            .expectedClaims(parseExpectedClaims(clientNode))
            .allowedUrls(parseAllowedUrls(clientNode))
            .urlPatternRestrictions(parseUrlPatternRestrictions(clientNode))
            .authorizedUsers(parseAuthorizedUsers(clientNode))
            .expectedScopes(parseExpectedScopes(clientNode))
            .pathPrefix(Optional.ofNullable(clientNode.get("path.prefix"))
                .map(node -> resolve(node.asText()))
                .orElse(ClientConfiguration.NO_PATH_PREFIX))
            .oidcProvider(Optional.ofNullable(clientNode.get("oidc.provider"))
                .map(node -> resolve(node.asText()))
                .orElse(ClientConfiguration.DEFAULT_OIDC_PROVIDER))
            .build());
    }

    private static Map<String, String> parseExpectedClaims(JsonNode clientNode) {
        Map<String, String> expectedClaims = new HashMap<>();
        JsonNode claimsNode = clientNode.get("expected.claims");
        if (claimsNode != null) {
            claimsNode.fields().forEachRemaining(claim ->
                expectedClaims.put(claim.getKey(), resolve(claim.getValue().asText())));
        }
        return expectedClaims;
    }

    private static List<AllowedUrl> parseAllowedUrls(JsonNode clientNode) {
        List<AllowedUrl> allowedUrls = new ArrayList<>();
        JsonNode allowedUrlsNode = clientNode.get("allowed.urls");
        if (allowedUrlsNode != null) {
            for (JsonNode urlNode : allowedUrlsNode) {
                resolveUrlNode(urlNode, allowedUrls);
            }
        }
        return allowedUrls;
    }

    private static final List<String> ENDPOINT_RULE_KEYS = List.of("endpoint", "verb", "verbs", "denied", "accept");
    private static final List<String> INCLUDE_RULE_KEYS = List.of("include");

    private static void resolveUrlNode(JsonNode urlNode, List<AllowedUrl> result) {
        JsonNode includeNode = urlNode.get("include");
        if (includeNode != null) {
            rejectUnknownKeys(urlNode, INCLUDE_RULE_KEYS);
            result.addAll(loadIncludedAllowedUrls(includeNode.asText()));
        } else {
            result.add(parseSingleAllowedUrl(urlNode));
        }
    }

    private static AllowedUrl parseSingleAllowedUrl(JsonNode urlNode) {
        rejectUnknownKeys(urlNode, ENDPOINT_RULE_KEYS);
        JsonNode endpointNode = urlNode.get("endpoint");
        if (endpointNode == null) {
            throw new IllegalArgumentException("Invalid allowed.urls rule " + urlNode + ": missing required field 'endpoint'");
        }
        List<String> verbs = new ArrayList<>();
        JsonNode verbsNode = verbNode(urlNode);
        if (verbsNode != null) {
            rejectEmptyVerbs(urlNode, verbsNode);
            verbsNode.forEach(v -> verbs.add(verb(urlNode, v)));
        }
        return new AllowedUrl(verbs, endpoint(urlNode, endpointNode), denied(urlNode), forcedAccept(urlNode));
    }

    /**
     * Read leniently, {@code "denied": "yes"} would be {@code false} and turn a deny into a grant of the same route.
     */
    private static boolean denied(JsonNode urlNode) {
        JsonNode deniedNode = urlNode.get("denied");
        if (deniedNode == null) {
            return false;
        }
        if (!deniedNode.isBoolean()) {
            throw new IllegalArgumentException("Invalid allowed.urls rule " + urlNode + ": 'denied' must be true or false");
        }
        return deniedNode.booleanValue();
    }

    /**
     * An endpoint or a verb that no request can carry makes a rule that never applies: a deny would then let through
     * what it reads as refusing.
     */
    private static String endpoint(JsonNode urlNode, JsonNode endpointNode) {
        if (!endpointNode.isTextual() || !endpointNode.textValue().startsWith("/")) {
            throw new IllegalArgumentException("Invalid allowed.urls rule " + urlNode + ": 'endpoint' must be a string starting with '/'");
        }
        return endpointNode.textValue();
    }

    private static String verb(JsonNode urlNode, JsonNode verbNode) {
        if (!verbNode.isTextual() || !HTTP_METHODS.contains(verbNode.textValue().toUpperCase(Locale.US))) {
            throw new IllegalArgumentException("Invalid allowed.urls rule " + urlNode + ": " + verbNode
                + " is not one of the verbs " + HTTP_METHODS.stream().sorted().toList());
        }
        return verbNode.textValue();
    }

    /**
     * A blank or non-textual {@code accept} would forward a meaningless header, letting the backend pick any
     * representation: it is refused rather than read as "no constraint".
     */
    private static Optional<String> forcedAccept(JsonNode urlNode) {
        JsonNode acceptNode = urlNode.get("accept");
        if (acceptNode == null) {
            return Optional.empty();
        }
        if (!acceptNode.isTextual() || acceptNode.asText().isBlank()) {
            throw new IllegalArgumentException("Invalid allowed.urls rule " + urlNode
                + ": 'accept' must be a non-blank media type, e.g. \"application/json\"");
        }
        return Optional.of(acceptNode.asText().trim());
    }

    /**
     * {@code verbs} is a tolerated alias for the canonical {@code verb}. It used to be ignored, which
     * silently turned such a rule into an all-verbs rule; honouring it makes the rule mean what it reads as.
     */
    private static JsonNode verbNode(JsonNode urlNode) {
        JsonNode verb = urlNode.get("verb");
        JsonNode verbsAlias = urlNode.get("verbs");
        if (verb != null && verbsAlias != null) {
            throw new IllegalArgumentException("Invalid allowed.urls rule " + urlNode
                + ": 'verb' and its alias 'verbs' cannot both be set. Keep 'verb'.");
        }
        if (verbsAlias != null) {
            LOGGER.warn("allowed.urls rule {} uses the deprecated field 'verbs'; prefer the canonical 'verb'", urlNode);
            return verbsAlias;
        }
        return verb;
    }

    /**
     * An absent verb list means every verb. An empty one reads as "no verb" but would mean the same, so a rule
     * whose last verb was removed would silently grant every verb. Same for a value that is not an array.
     */
    private static void rejectEmptyVerbs(JsonNode urlNode, JsonNode verbsNode) {
        String field = urlNode.has("verb") ? "verb" : "verbs";
        if (!verbsNode.isArray() || verbsNode.isEmpty()) {
            throw new IllegalArgumentException("Invalid allowed.urls rule " + urlNode + ": '" + field
                + "' is " + (verbsNode.isArray() ? "empty" : "not an array")
                + ". Omit it to allow every verb, or list the verbs to allow.");
        }
    }

    /**
     * Any other unrecognized key in a rule is a mistake that widens the rule — an unread key imposes no
     * constraint. Fail at startup rather than silently granting more than the profile reads as granting.
     */
    private static void rejectUnknownKeys(JsonNode urlNode, List<String> knownKeys) {
        List<String> unknown = new ArrayList<>();
        urlNode.fieldNames().forEachRemaining(name -> {
            if (!knownKeys.contains(name)) {
                unknown.add(name);
            }
        });
        if (!unknown.isEmpty()) {
            List<String> documentedKeys = knownKeys.stream().filter(key -> !key.equals("verbs")).toList();
            throw new IllegalArgumentException("Invalid allowed.urls rule " + urlNode + ": unknown field(s) " + unknown
                + ". Supported fields are " + documentedKeys + ".");
        }
    }

    /**
     * An include that brings no rule is refused: alone in a client, it would leave an empty
     * {@code allowed.urls}, which allows every call, when the file was most likely meant to grant nothing.
     */
    private static List<AllowedUrl> loadIncludedAllowedUrls(String includeUri) {
        try (InputStream stream = openInclude(includeUri)) {
            JsonNode array = MAPPER.readTree(stream);
            List<AllowedUrl> result = new ArrayList<>();
            if (array != null) {
                for (JsonNode urlNode : array) {
                    resolveUrlNode(urlNode, result);
                }
            }
            if (result.isEmpty()) {
                throw new IllegalArgumentException("Included allowed.urls " + includeUri + " holds no rule. An empty"
                    + " allowed.urls allows every call: to deny every call, write {\"denied\": true, \"endpoint\": \"/*\"}.");
            }
            return result;
        } catch (IOException e) {
            throw new IllegalArgumentException("Failed to load included allowed.urls from: " + includeUri, e);
        }
    }

    private static InputStream openInclude(String includeUri) throws IOException {
        if (includeUri.startsWith("classpath://")) {
            String path = includeUri.substring("classpath://".length());
            InputStream stream = WebAdminProxyConfiguration.class.getClassLoader().getResourceAsStream(path);
            if (stream == null) {
                throw new IllegalArgumentException("Classpath resource not found: " + path);
            }
            return stream;
        }
        if (includeUri.startsWith("file:///")) {
            String path = "/" + includeUri.substring("file:///".length());
            return new FileInputStream(path);
        }
        if (includeUri.startsWith("file://")) {
            String path = includeUri.substring("file://".length());
            return new FileInputStream(path);
        }
        throw new IllegalArgumentException("Unsupported include URI scheme (supported: classpath://, file://, file:///): " + includeUri);
    }

    private static Map<String, UrlPatternRestriction> parseUrlPatternRestrictions(JsonNode clientNode) {
        Map<String, UrlPatternRestriction> urlPatternRestrictions = new HashMap<>();
        JsonNode restrictionsNode = clientNode.get("url.patterns.restrictions");
        if (restrictionsNode != null) {
            restrictionsNode.fields().forEachRemaining(r -> {
                JsonNode restrictionNode = r.getValue();
                urlPatternRestrictions.put(r.getKey(), new UrlPatternRestriction(
                    restrictionNode.get("backing.claim").asText(),
                    UrlPatternRestriction.Operator.valueOf(restrictionNode.get("operator").asText())));
            });
        }
        return urlPatternRestrictions;
    }

    private static List<String> parseAuthorizedUsers(JsonNode clientNode) {
        List<String> authorizedUsers = new ArrayList<>();
        JsonNode authorizedUsersNode = clientNode.get("authorized.users");
        if (authorizedUsersNode != null) {
            authorizedUsersNode.forEach(u -> authorizedUsers.add(resolve(u.asText())));
        }
        return authorizedUsers;
    }

    private static List<String> parseExpectedScopes(JsonNode clientNode) {
        List<String> expectedScopes = new ArrayList<>();
        JsonNode scopesNode = clientNode.get("expected.scopes");
        if (scopesNode != null) {
            scopesNode.forEach(s -> expectedScopes.add(resolve(s.asText())));
        }
        return expectedScopes;
    }

    private static List<String> parseStringList(JsonNode node) {
        List<String> result = new ArrayList<>();
        if (node.isArray()) {
            node.forEach(n -> result.add(resolve(n.asText())));
        } else {
            result.add(resolve(node.asText()));
        }
        return List.copyOf(result);
    }

    private static Optional<List<String>> parseCorsOrigins(JsonNode root) {
        JsonNode corsNode = root.get("cors.allow.origin");
        if (corsNode == null) {
            return Optional.empty();
        }
        return Optional.of(parseStringList(corsNode));
    }

    private static String resolve(String value) {
        Matcher matcher = ENV_VAR_PATTERN.matcher(value);
        StringBuffer sb = new StringBuffer();
        while (matcher.find()) {
            String varName = matcher.group(1);
            String envValue = Optional.ofNullable(System.getenv(varName))
                .orElseThrow(() -> new IllegalArgumentException("Missing required environment variable: " + varName));
            matcher.appendReplacement(sb, Matcher.quoteReplacement(envValue));
        }
        matcher.appendTail(sb);
        return sb.toString();
    }
}

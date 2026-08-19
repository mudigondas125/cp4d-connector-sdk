/* *************************************************** */

/* (C) Copyright IBM Corp. 2026                        */

/* *************************************************** */
package com.ibm.connect.restconnector;

import static org.slf4j.LoggerFactory.getLogger;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.slf4j.Logger;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Fetches and caches OAuth 2.0 access tokens obtained via the {@code client_credentials} grant.
 *
 * <p>Tokens are cached per (token URL, client ID, scope) key and automatically refreshed shortly
 * before they expire (based on the {@code expires_in} field returned by the token endpoint), so
 * callers can invoke {@link #getAccessToken} on every request without paying for a token exchange
 * round-trip each time.
 *
 * <p>Thread-safe: concurrent callers requesting the same token key while a refresh is in flight
 * block on a per-key lock rather than performing duplicate token requests.
 */
final class OAuth2ClientCredentialsTokenCache
{
    private static final Logger LOGGER = getLogger(OAuth2ClientCredentialsTokenCache.class);

    private static final int HTTP_TIMEOUT_SECONDS = 30;
    private static final int EXPIRY_BUFFER_SECONDS = 60;
    private static final long DEFAULT_EXPIRES_IN_SECONDS = 3600L;

    private static final HttpClient HTTP_CLIENT = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(HTTP_TIMEOUT_SECONDS))
            .build();

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final Map<String, CachedToken> CACHE = new ConcurrentHashMap<>();
    private static final Map<String, Object> LOCKS = new ConcurrentHashMap<>();

    private OAuth2ClientCredentialsTokenCache()
    {
        // prevent instantiation
    }

    /**
     * Returns a valid access token for the given client_credentials configuration, fetching (or
     * refreshing) it if necessary.
     *
     * @param tokenUrl
     *            the OAuth 2.0 token endpoint URL
     * @param clientId
     *            the OAuth 2.0 client ID
     * @param clientSecret
     *            the OAuth 2.0 client secret
     * @param scope
     *            the OAuth 2.0 scope, or {@code null} if not required
     * @return a valid access token
     * @throws IOException
     *             if the token request fails
     */
    static String getAccessToken(String tokenUrl, String clientId, String clientSecret, String scope)
            throws IOException
    {
        final String cacheKey = tokenUrl + "|" + clientId + "|" + (scope != null ? scope : "");

        final CachedToken cached = CACHE.get(cacheKey);
        if (cached != null && cached.isValid()) {
            return cached.accessToken;
        }

        final Object lock = LOCKS.computeIfAbsent(cacheKey, k -> new Object());
        synchronized (lock) {
            final CachedToken recheck = CACHE.get(cacheKey);
            if (recheck != null && recheck.isValid()) {
                return recheck.accessToken;
            }
            final CachedToken fetched = fetchToken(tokenUrl, clientId, clientSecret, scope);
            CACHE.put(cacheKey, fetched);
            return fetched.accessToken;
        }
    }

    private static CachedToken fetchToken(String tokenUrl, String clientId, String clientSecret, String scope)
            throws IOException
    {
        final StringBuilder body = new StringBuilder();
        body.append("grant_type=client_credentials");
        body.append("&client_id=").append(URLEncoder.encode(clientId, StandardCharsets.UTF_8));
        body.append("&client_secret=").append(URLEncoder.encode(clientSecret, StandardCharsets.UTF_8));
        if (scope != null && !scope.isEmpty()) {
            body.append("&scope=").append(URLEncoder.encode(scope, StandardCharsets.UTF_8));
        }

        final HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(tokenUrl))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
                .build();

        final HttpResponse<String> response;
        try {
            response = HTTP_CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("OAuth2 client_credentials token request to '" + tokenUrl + "' was interrupted", e);
        }

        if (response.statusCode() / 100 != 2) {
            throw new IOException("OAuth2 client_credentials token request to '" + tokenUrl
                    + "' failed with status " + response.statusCode() + ": " + response.body());
        }

        final JsonNode json = MAPPER.readTree(response.body());
        final JsonNode tokenNode = json.get("access_token");
        if (tokenNode == null || tokenNode.isNull()) {
            throw new IOException("OAuth2 client_credentials token response from '" + tokenUrl
                    + "' did not contain 'access_token'");
        }

        final long expiresInSeconds = json.hasNonNull("expires_in")
                ? json.get("expires_in").asLong() : DEFAULT_EXPIRES_IN_SECONDS;
        final Instant expiryTime = Instant.now().plusSeconds(Math.max(expiresInSeconds - EXPIRY_BUFFER_SECONDS, 0));

        LOGGER.debug("Fetched OAuth2 client_credentials access token from '{}', expires in {}s",
                tokenUrl, expiresInSeconds);
        return new CachedToken(tokenNode.asText(), expiryTime);
    }

    private static final class CachedToken
    {
        private final String accessToken;
        private final Instant expiryTime;

        private CachedToken(String accessToken, Instant expiryTime)
        {
            this.accessToken = accessToken;
            this.expiryTime = expiryTime;
        }

        private boolean isValid()
        {
            return Instant.now().isBefore(expiryTime);
        }
    }
}

// Made with Bob

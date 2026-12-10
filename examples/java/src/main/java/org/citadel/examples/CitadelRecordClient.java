package org.citadel.examples;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonElement;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import java.io.IOException;
import java.io.StringReader;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Native v1 stored-record example. The application retains its encrypted blob.
 * TLS certificate and hostname validation use the JDK trust configuration.
 * This is not a Google KMS client or a local encryption implementation.
 */
public final class CitadelRecordClient implements AutoCloseable {
    private static final int MAX_RESPONSE = 4 * 1024 * 1024;
    private static final Gson JSON = new GsonBuilder().setStrictness(Strictness.STRICT).create();
    private final URI origin;
    private final String credential;
    private final String keyId;
    private final HttpClient client;

    public CitadelRecordClient(URI origin, String credential, String keyId) {
        Objects.requireNonNull(origin, "origin");
        if (!"https".equalsIgnoreCase(origin.getScheme()) || origin.getHost() == null
                || origin.getRawUserInfo() != null || origin.getRawQuery() != null
                || origin.getRawFragment() != null
                || !(origin.getRawPath().isEmpty() || origin.getRawPath().equals("/"))) {
            throw new IllegalArgumentException("expected an HTTPS service origin");
        }
        if (credential == null || credential.isBlank()
                || credential.chars().anyMatch(Character::isISOControl)
                || keyId == null || !keyId.matches("[0-9a-f]{32}")) {
            throw new IllegalArgumentException("expected a credential and canonical key ID");
        }
        this.origin = origin;
        this.credential = credential;
        this.keyId = keyId;
        this.client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }

    private static void text(String value, int maximum, String field) {
        if (value == null) throw new IllegalArgumentException("missing " + field);
        try {
            int bytes = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(value)).remaining();
            if (bytes > maximum) throw new IllegalArgumentException(field + " exceeds client bound");
        } catch (CharacterCodingException error) {
            throw new IllegalArgumentException("invalid Unicode in " + field);
        }
    }

    private static String recordPath(String id) {
        text(id, 256, "record ID");
        if (id.isEmpty() || id.equals(".") || id.equals("..")) {
            throw new IllegalArgumentException("invalid record ID");
        }
        return URLEncoder.encode(id, StandardCharsets.UTF_8).replace("+", "%20").replace("%7E", "~");
    }

    private static JsonObject fields(String aad, String context) {
        text(aad, 65536, "AAD");
        text(context, 4096, "context");
        JsonObject body = new JsonObject();
        body.addProperty("aad", aad);
        body.addProperty("context", context);
        return body;
    }

    private static String string(JsonObject object, String name) throws IOException {
        JsonElement element = object.get(name);
        if (element == null || !element.isJsonPrimitive() || !element.getAsJsonPrimitive().isString()) {
            throw new IOException("invalid Citadel response");
        }
        return element.getAsString();
    }

    private JsonObject post(String path, JsonObject body) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(origin.resolve(path)).timeout(Duration.ofSeconds(30))
                .header("Authorization", "Bearer " + credential).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(JSON.toJson(body), StandardCharsets.UTF_8)).build();
        var future = client.sendAsync(request, info -> new LimitedBody(MAX_RESPONSE));
        try {
            HttpResponse<byte[]> response = future.get(30, TimeUnit.SECONDS);
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                // Includes every redirect; never forward bearer credentials elsewhere.
                throw new IOException("Citadel returned HTTP " + response.statusCode());
            }
            try (JsonReader reader = new JsonReader(new StringReader(
                    StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                            .decode(ByteBuffer.wrap(response.body())).toString()))) {
                JsonObject result = JSON.fromJson(reader, JsonObject.class);
                if (result == null || reader.peek() != JsonToken.END_DOCUMENT) {
                    throw new IOException("invalid Citadel response");
                }
                return result;
            } catch (RuntimeException error) {
                throw new IOException("invalid Citadel response");
            }
        } catch (TimeoutException error) {
            future.cancel(true);
            throw new IOException("Citadel request timed out");
        } catch (ExecutionException error) {
            throw new IOException("Citadel request failed", error.getCause());
        } catch (InterruptedException error) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            throw error;
        }
    }

    public JsonObject encrypt(String id, String plaintext, String aad, String context)
            throws IOException, InterruptedException {
        String record = recordPath(id);
        text(plaintext, 1024 * 1024, "plaintext");
        JsonObject body = fields(aad, context);
        body.addProperty("plaintext", plaintext);
        JsonObject blob = post("/api/v1/keys/" + keyId + "/records/" + record + "/encrypt", body);
        if (!keyId.equals(string(blob, "key_id"))) throw new IOException("unexpected record key");
        return blob;
    }

    public String decrypt(String id, JsonObject blob, String aad, String context)
            throws IOException, InterruptedException {
        String record = recordPath(id);
        if (blob == null || !keyId.equals(string(blob, "key_id"))) {
            throw new IllegalArgumentException("record does not match assigned key");
        }
        JsonObject body = fields(aad, context);
        body.add("blob", blob.deepCopy());
        return string(post("/api/v1/records/" + record + "/decrypt", body), "plaintext");
    }

    @Override public void close() { client.close(); }

    private static final class LimitedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final HttpResponse.BodySubscriber<byte[]> delegate = HttpResponse.BodySubscribers.ofByteArray();
        private final long maximum;
        private long received;
        private Flow.Subscription subscription;
        LimitedBody(long maximum) { this.maximum = maximum; }
        @Override public CompletionStage<byte[]> getBody() { return delegate.getBody(); }
        @Override public void onSubscribe(Flow.Subscription value) { subscription = value; delegate.onSubscribe(value); }
        @Override public void onNext(List<ByteBuffer> buffers) {
            for (ByteBuffer buffer : buffers) received += buffer.remaining();
            if (received > maximum) {
                subscription.cancel();
                delegate.onError(new IOException("Citadel response exceeds client bound"));
            } else delegate.onNext(buffers);
        }
        @Override public void onError(Throwable error) { delegate.onError(error); }
        @Override public void onComplete() { delegate.onComplete(); }
    }
}
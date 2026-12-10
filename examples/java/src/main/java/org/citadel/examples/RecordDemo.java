package org.citadel.examples;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.Strictness;
import java.io.InputStreamReader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.charset.CodingErrorAction;

/** Reads one bounded JSON command on standard input, never credentials in argv.
 * Outputs the encrypted blob, or explicitly requested plaintext, to stdout.
 */
public final class RecordDemo {
    private RecordDemo() {}
    private static String field(JsonObject value, String name) {
        var element = value.get(name);
        if (element == null || !element.isJsonPrimitive() || !element.getAsJsonPrimitive().isString())
            throw new IllegalArgumentException("expected string " + name);
        return element.getAsString();
    }
    public static void main(String[] args) throws Exception {
        if (args.length != 0) throw new IllegalArgumentException("configuration uses environment, command uses stdin");
        Gson json = new GsonBuilder().setStrictness(Strictness.STRICT).create();
        String input;
        try (var reader = new InputStreamReader(System.in, StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT))) {
            StringBuilder bounded = new StringBuilder();
            char[] buffer = new char[4096];
            int count;
            while ((count = reader.read(buffer)) != -1) {
                bounded.append(buffer, 0, count);
                if (bounded.length() > 4 * 1024 * 1024) throw new IllegalArgumentException("command exceeds bound");
            }
            input = bounded.toString();
        }
        JsonObject command = json.fromJson(input, JsonObject.class);
        try (var client = new CitadelRecordClient(URI.create(System.getenv("CITADEL_ORIGIN")),
                System.getenv("CITADEL_CREDENTIAL"), System.getenv("CITADEL_KEY_ID"))) {
            String operation = field(command, "operation");
            String id = field(command, "record");
            String aad = field(command, "aad");
            String context = field(command, "context");
            if (operation.equals("encrypt")) {
                System.out.println(json.toJson(client.encrypt(id, field(command, "plaintext"), aad, context)));
            } else if (operation.equals("decrypt")) {
                JsonObject response = new JsonObject();
                response.addProperty("plaintext", client.decrypt(id, command.getAsJsonObject("blob"), aad, context));
                System.out.println(json.toJson(response));
            } else throw new IllegalArgumentException("unsupported operation");
        }
    }
}
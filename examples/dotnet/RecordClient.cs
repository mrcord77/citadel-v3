using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Citadel.Examples;

public sealed class RecordClient : IDisposable
{
    private readonly HttpClient http;
    private readonly string keyId;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public RecordClient(Uri origin, string credential, string keyId)
    {
        if (!origin.IsAbsoluteUri || origin.Scheme != "https" || origin.AbsolutePath != "/"
            || origin.UserInfo != "" || origin.Query != "" || origin.Fragment != "")
            throw new ArgumentException("Expected an HTTPS service origin.");
        if (!Regex.IsMatch(keyId, @"\A[0-9a-f]{32}\z") || string.IsNullOrWhiteSpace(credential)
            || credential.Any(char.IsControl))
            throw new ArgumentException("Expected a canonical key ID and credential.");
        this.keyId = keyId;
        http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
        {
            BaseAddress = origin,
            Timeout = TimeSpan.FromSeconds(30),
            MaxResponseContentBufferSize = 4 * 1024 * 1024
        };
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", credential);
    }

    private static string RecordPath(string id, string aad, string context)
    {
        if (id is "" or "." or ".." || Utf8.GetByteCount(id) > 256
            || Utf8.GetByteCount(aad) > 65536 || Utf8.GetByteCount(context) > 4096)
            throw new ArgumentException("Invalid record identifier or context.");
        return Uri.EscapeDataString(id);
    }

    private async Task<JsonElement> PostAsync(string path, object payload, CancellationToken cancellation)
    {
        using var content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(payload));
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var response = await http.PostAsync(path, content, cancellation);
        response.EnsureSuccessStatusCode();
        using var document = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(cancellation));
        return document.RootElement.Clone();
    }

    private void CheckKey(JsonElement blob)
    {
        if (blob.GetProperty("key_id").GetString() != keyId)
            throw new InvalidDataException("Record belongs to a different key.");
    }

    public async Task<JsonElement> EncryptAsync(string record, string plaintext, string aad,
                                                 string context, CancellationToken cancellation = default)
    {
        if (Utf8.GetByteCount(plaintext) > 1024 * 1024)
            throw new ArgumentException("Plaintext exceeds client bound.");
        var id = RecordPath(record, aad, context);
        var blob = await PostAsync($"/api/v1/keys/{keyId}/records/{id}/encrypt",
                                   new { plaintext, aad, context }, cancellation);
        CheckKey(blob);
        return blob;
    }

    public async Task<string> DecryptAsync(string record, JsonElement blob, string aad,
                                           string context, CancellationToken cancellation = default)
    {
        CheckKey(blob);
        var id = RecordPath(record, aad, context);
        var result = await PostAsync($"/api/v1/records/{id}/decrypt", new { blob, aad, context }, cancellation);
        return result.GetProperty("plaintext").GetString() ?? throw new InvalidDataException("Missing plaintext.");
    }

    public void Dispose() => http.Dispose();
}

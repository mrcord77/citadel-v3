using System.Text.Json;
using Citadel.Examples;

static string Setting(string name) => Environment.GetEnvironmentVariable(name)
    ?? throw new ArgumentException("Missing required setting.");
try
{
    using var doc = await JsonDocument.ParseAsync(Console.OpenStandardInput());
    var input = doc.RootElement;
    string Text(string field) => input.GetProperty(field).GetString() ?? throw new JsonException();
    using var client = new RecordClient(new Uri(Setting("CITADEL_ORIGIN")), Setting("CITADEL_CREDENTIAL"),
                                        Setting("CITADEL_KEY_ID"));
    var record = Text("record");
    var aad = Text("aad");
    var context = Text("context");
    object result = Text("operation") switch
    {
        "encrypt" => await client.EncryptAsync(record, Text("plaintext"), aad, context),
        "decrypt" => new { plaintext = await client.DecryptAsync(record, input.GetProperty("blob"), aad, context) },
        _ => throw new ArgumentException("Unknown operation.")
    };
    await JsonSerializer.SerializeAsync(Console.OpenStandardOutput(), result);
    return 0;
}
catch (Exception e) when (e is ArgumentException or FormatException or InvalidOperationException
                          or IOException or JsonException or HttpRequestException or OperationCanceledException
                          or KeyNotFoundException or InvalidDataException)
{
    Console.Error.WriteLine("Citadel record operation failed.");
    return 1;
}

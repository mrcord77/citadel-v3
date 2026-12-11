# .NET stored-record client

Applications use RecordClient to encrypt UTF-8 text and retain the encrypted JSON blob in their own storage. Supply the same record ID, AAD, context and assigned key ID to decrypt. The service enforces the credential and the key state on each request.

Build with the .NET 10 SDK. This example uses only the standard library.

```sh
dotnet build examples/dotnet -c Release
```

The example command reads one JSON document from standard input. Set CITADEL_ORIGIN to the HTTPS service origin, CITADEL_KEY_ID to the canonical key ID, and CITADEL_CREDENTIAL through your application's secret mechanism. Use the platform trust store for the service certificate. The client disables redirects.

```json
{"operation":"encrypt","record":"invoice-306","aad":"tenant-one","context":"invoice-v1","plaintext":"Public example"}
```

Run the built CitadelRecords.dll with dotnet and save its encrypted JSON output. For decryption, send the same record, AAD and context with operation set to decrypt and the saved JSON object under blob. The command writes requested plaintext to standard output. In a service use the asynchronous RecordClient methods directly and reuse the client for its assigned key and credential.

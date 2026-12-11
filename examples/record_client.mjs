// Native v1 stored-record client for Node.js. The application owns the blob.
export function recordClient(origin, credential, keyId) {
  const url = new URL(origin);
  if (url.protocol !== "https:" || url.username || url.password ||
      url.pathname !== "/" || url.search || url.hash) {
    throw new TypeError("expected an HTTPS service origin");
  }
  if (typeof credential !== "string" || !credential.trim() ||
      typeof keyId !== "string" || !/^[0-9a-f]{32}$/.test(keyId)) {
    throw new TypeError("expected a credential and a canonical key ID");
  }

  function recordPath(id) {
    if (typeof id !== "string" || !id || id === "." || id === ".." ||
        Buffer.byteLength(id, "utf8") > 256) {
      throw new TypeError("invalid record ID");
    }
    return encodeURIComponent(id);
  }

  async function post(path, body) {
    const response = await fetch(new URL(path, url), {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(30_000),
      headers: {Authorization: "Bearer " + credential, "Content-Type": "application/json"},
      body: JSON.stringify(body),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error("Citadel returned HTTP " + response.status);
    }
    return response.json();
  }

  function fields(aad, context) {
    if (typeof aad !== "string" || typeof context !== "string") {
      throw new TypeError("expected string aad and context");
    }
    return {aad, context};
  }

  return {
    async encrypt(id, plaintext, aad, context) {
      if (typeof plaintext !== "string") throw new TypeError("expected UTF-8 text");
      const blob = await post("/api/v1/keys/" + keyId + "/records/" + recordPath(id) + "/encrypt",
                              {...fields(aad, context), plaintext});
      if (blob?.key_id !== keyId) throw new Error("unexpected record key");
      return blob;
    },
    async decrypt(id, blob, aad, context) {
      if (blob?.key_id !== keyId) throw new Error("record does not match the assigned key");
      const response = await post("/api/v1/records/" + recordPath(id) + "/decrypt",
                                  {...fields(aad, context), blob});
      if (typeof response?.plaintext !== "string") throw new Error("invalid record response");
      return response.plaintext;
    },
  };
}

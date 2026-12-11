import {readFileSync} from "node:fs";
import {recordClient} from "../../examples/record_client.mjs";

const {method, key, args} = JSON.parse(readFileSync(0, "utf8"));
if (method !== "encrypt" && method !== "decrypt") throw new Error("invalid fixture");
const client = recordClient(process.env.CITADEL_API_URL, process.env.CITADEL_API_KEY, key);
try {
  const value = await client[method](...args);
  process.stdout.write(JSON.stringify(value));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}

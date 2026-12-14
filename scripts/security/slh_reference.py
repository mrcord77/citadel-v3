"""Independent test-only SLH verification through the pinned Cloudflare CIRCL executable."""
import json
import os
import subprocess


def evp_verifier():
    """Independent Cloudflare CIRCL Go implementation, never used in production."""
    binary = os.environ["CITADEL_SLH_GO_REFERENCE"]
    def verify(public, signature, message, context=b""):
        request = dict(public_key_hex=public.hex(), signature_hex=signature.hex(), message_hex=message.hex(), context_hex=context.hex())
        result = subprocess.run([binary], input=json.dumps(request), text=True, capture_output=True, check=True, timeout=120)
        response=json.loads(result.stdout)
        if (type(response.get("valid")) is not bool or response.get("algorithm")!="SLH-DSA-SHA2-128s"
                or response.get("implementation")!="Cloudflare CIRCL v1.6.5"):
            raise ValueError("independent verifier response is invalid")
        return response["valid"]
    return verify, "Cloudflare CIRCL v1.6.5"


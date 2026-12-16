import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import sun.security.pkcs11.wrapper.*;
import static sun.security.pkcs11.wrapper.PKCS11Constants.*;

public class Client {
    static long find(PKCS11 token, long session, long kind, byte id) throws Exception {
        token.C_FindObjectsInit(session, new CK_ATTRIBUTE[]{new CK_ATTRIBUTE(CKA_CLASS, kind), new CK_ATTRIBUTE(CKA_ID, new byte[]{id})});
        long[] result = token.C_FindObjects(session, 2);
        token.C_FindObjectsFinal(session);
        if(result.length != 1) throw new Exception("Expected exactly one object");
        return result[0];
    }
    public static void main(String[] args) throws Exception {
        String module = args[0];
        char[] pin = new BufferedReader(new InputStreamReader(System.in)).readLine().toCharArray();
        PKCS11 token = PKCS11.getInstance(module, "C_GetFunctionList", null, false);
        long session = token.C_OpenSession(1, CKF_SERIAL_SESSION, null, null);
        token.C_Login(session, CKU_USER, pin);
        Arrays.fill(pin, '\0');
        long privateKey = find(token, session, CKO_PRIVATE_KEY, (byte)1);
        long publicKey = find(token, session, CKO_PUBLIC_KEY, (byte)1);
        byte[] message = new byte[]{73, 110, 118, 111, 105, 99, 101, 0, -1};
        CK_MECHANISM ed = new CK_MECHANISM(0x1057L);
        token.C_SignInit(session, ed, privateKey);
        byte[] signature = token.C_Sign(session, message);
        if(signature.length != 64) throw new Exception("Wrong signature length");
        Signature verifier = Signature.getInstance("Ed25519");
        CK_ATTRIBUTE[] publicValue = {new CK_ATTRIBUTE(CKA_PUBLIC_KEY_INFO)};
        token.C_GetAttributeValue(session, publicKey, publicValue);
        PublicKey parsed = KeyFactory.getInstance("Ed25519").generatePublic(new java.security.spec.X509EncodedKeySpec((byte[])publicValue[0].pValue));
        verifier.initVerify(parsed);
        verifier.update(message);
        if(!verifier.verify(signature)) throw new Exception("Independent Java signature verification failed");
        token.C_VerifyInit(session, ed, publicKey);
        token.C_Verify(session, message, signature);
        signature[0] ^= 1;
        token.C_VerifyInit(session, ed, publicKey);
        try {
            token.C_Verify(session, message, signature);
            throw new Exception("Altered signature accepted");
        } catch(PKCS11Exception expected) {
            if(expected.getErrorCode() != 0xC0L) throw expected;
        }
        token.C_Logout(session);
        token.C_CloseSession(session);
        token.C_Finalize(null);
        System.out.println("PASS Java native PKCS11 binding and independent Ed25519 verification");
    }
}

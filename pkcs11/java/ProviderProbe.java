import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;

public class ProviderProbe {
    public static void main(String[] args) throws Exception {
        BufferedReader input = new BufferedReader(new InputStreamReader(System.in));
        char[] pin = input.readLine().toCharArray();
        Provider provider = Security.getProvider("SunPKCS11").configure(args[0]);
        Security.addProvider(provider);
        System.out.println("PROVIDER " + provider.getName());
        for (Provider.Service service : provider.getServices())
            System.out.println("SERVICE " + service.getType() + " " + service.getAlgorithm());
        KeyStore store = KeyStore.getInstance("PKCS11", provider);
        store.load(null, pin);
        Arrays.fill(pin, '\0');
        System.out.println("KEYSTORE_ALIASES " + store.size());
        if (store.size() == 0)
            System.out.println("LIMITATION No certificate-associated private keys exposed to Java KeyStore");
        else {
            String alias = null;
            for (Enumeration<String> aliases = store.aliases(); aliases.hasMoreElements();) {
                String candidate = aliases.nextElement();
                if (store.isKeyEntry(candidate)) { alias = candidate; break; }
            }
            if (alias == null) throw new Exception("No private key alias");
            PrivateKey key = (PrivateKey)store.getKey(alias, null);
            if (key.getEncoded() != null) throw new Exception("Token private key exported");
            byte[] message = new byte[]{73, 110, 118, 111, 105, 99, 101, 0, -1};
            Signature signer = Signature.getInstance("SHA256withRSA", provider);
            signer.initSign(key);
            signer.update(message, 0, 3);
            signer.update(message, 3, message.length - 3);
            byte[] signature = signer.sign();
            Signature verifier = Signature.getInstance("SHA256withRSA");
            verifier.initVerify(store.getCertificate(alias));
            verifier.update(message);
            if (!verifier.verify(signature)) throw new Exception("Java provider signature failed independent verification");
            signature[0] ^= 1;
            verifier.initVerify(store.getCertificate(alias));
            verifier.update(message);
            if (verifier.verify(signature)) throw new Exception("Altered signature accepted");
            System.out.println("PASS SunPKCS11 provider signing and independent verification");
            PublicKey publicKey = store.getCertificate(alias).getPublicKey();
            ExecutorService workers = Executors.newFixedThreadPool(4);
            try {
                ArrayList<Future<Boolean>> futures = new ArrayList<>();
                for (int task = 0; task < 16; task++) futures.add(workers.submit(() -> {
                    Signature operation = Signature.getInstance("SHA256withRSA", provider);
                    operation.initSign(key);
                    operation.update(message);
                    byte[] signed = operation.sign();
                    Signature independent = Signature.getInstance("SHA256withRSA");
                    independent.initVerify(publicKey);
                    independent.update(message);
                    return independent.verify(signed);
                }));
                for (Future<Boolean> future : futures)
                    if (!future.get(20, TimeUnit.SECONDS)) throw new Exception("Concurrent signature mismatch");
            } finally { workers.shutdownNow(); }
            System.out.println("PASS 16 verified signatures across four Java workers");
            System.out.println("READY");
            System.out.flush();
            if (!"REVOKED".equals(input.readLine())) throw new Exception("Missing revocation step");
            boolean denied = false;
            try {
                Signature after = Signature.getInstance("SHA256withRSA", provider);
                after.initSign(key);
                after.update(message);
                after.sign();
            } catch (ProviderException | SignatureException expected) { denied = true; }
            if (!denied) throw new Exception("Revoked key signed through cached Java handle");
            System.out.println("PASS revoked key denied with cached Java handle");
        }
    }
}

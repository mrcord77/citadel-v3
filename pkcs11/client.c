#include <pkcs11.h>
#ifdef NDEBUG
#error Client rehearsal requires assertions
#endif
#include <assert.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

static CK_FUNCTION_LIST_PTR token;

static CK_OBJECT_HANDLE find(CK_SESSION_HANDLE session, CK_OBJECT_CLASS class, unsigned char id) {
    CK_ATTRIBUTE attrs[] = {{CKA_CLASS, &class, sizeof class}, {CKA_ID, &id, 1}};
    CK_OBJECT_HANDLE obj;
    CK_ULONG count;
    assert(token->C_FindObjectsInit(session, attrs, 2) == CKR_OK);
    assert(token->C_FindObjects(session, &obj, 1, &count) == CKR_OK && count == 1);
    assert(token->C_FindObjectsFinal(session) == CKR_OK);
    return obj;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    void *module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    assert(module);
    CK_C_GetFunctionList discover = (CK_C_GetFunctionList)dlsym(module, "C_GetFunctionList");
    assert(discover && discover(&token) == CKR_OK);
    assert(token->C_Initialize(NULL) == CKR_OK);
    CK_SESSION_HANDLE first, second;
    assert(token->C_OpenSession(1, CKF_SERIAL_SESSION, NULL, NULL, &first) == CKR_OK);
    assert(token->C_OpenSession(1, CKF_SERIAL_SESSION, NULL, NULL, &second) == CKR_OK);
    assert(token->C_Login(first, CKU_USER, (CK_UTF8CHAR_PTR)"invalid pin", 11) == CKR_PIN_INCORRECT);
    unsigned char pin[514];
    assert(fgets((char *)pin, sizeof pin, stdin));
    assert(token->C_Login(first, CKU_USER, pin, strcspn((char *)pin, "\n")) == CKR_OK);
    memset(pin, 0, sizeof pin);
    CK_OBJECT_HANDLE signer = find(first, CKO_PRIVATE_KEY, 1);
    CK_OBJECT_HANDLE verifier = find(second, CKO_PUBLIC_KEY, 1);
    CK_ATTRIBUTE secret = {CKA_VALUE, NULL, 0};
    assert(token->C_GetAttributeValue(first, signer, &secret, 1) == CKR_ATTRIBUTE_SENSITIVE);
    assert(secret.ulValueLen == CK_UNAVAILABLE_INFORMATION);
    CK_MECHANISM ed = {CKM_EDDSA, NULL, 0};
    CK_BYTE message[] = "Invoice 791\0USD\xff", signature[64], sealed[384], opened[384];
    CK_SESSION_HANDLE manager;
    assert(token->C_OpenSession(1, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &manager) == CKR_OK);
    assert(token->C_DestroyObject(manager, signer) == CKR_ACTION_PROHIBITED);
    CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
    CK_BYTE oid[] = {6, 3, 43, 101, 112};
    CK_ATTRIBUTE pubattrs[] = {{CKA_TOKEN, &yes, 1}, {CKA_VERIFY, &yes, 1}, {CKA_EC_PARAMS, oid, sizeof oid}};
    CK_ATTRIBUTE privattrs[] = {{CKA_TOKEN, &yes, 1}, {CKA_SIGN, &yes, 1}, {CKA_PRIVATE, &yes, 1},
                                {CKA_SENSITIVE, &yes, 1}, {CKA_EXTRACTABLE, &yes, 1}};
    CK_MECHANISM gen = {CKM_EC_EDWARDS_KEY_PAIR_GEN, NULL, 0};
    CK_OBJECT_HANDLE pubkey, privkey;
    assert(token->C_GenerateKeyPair(manager, &gen, pubattrs, 3, privattrs, 5, &pubkey, &privkey) == CKR_ATTRIBUTE_VALUE_INVALID);
    privattrs[4].pValue = &no;
    assert(token->C_GenerateKeyPair(manager, &gen, pubattrs, 3, privattrs, 5, &pubkey, &privkey) == CKR_OK);
    CK_ULONG generated_len = sizeof signature;
    assert(token->C_SignInit(manager, &ed, privkey) == CKR_OK);
    assert(token->C_Sign(manager, message, sizeof message, signature, &generated_len) == CKR_OK);
    assert(token->C_VerifyInit(manager, &ed, pubkey) == CKR_OK);
    assert(token->C_Verify(manager, message, sizeof message, signature, generated_len) == CKR_OK);
    assert(token->C_DestroyObject(first, privkey) == CKR_SESSION_READ_ONLY);
    assert(token->C_DestroyObject(manager, privkey) == CKR_OK);
    assert(token->C_SignInit(manager, &ed, privkey) == CKR_KEY_HANDLE_INVALID);
    assert(token->C_CloseSession(manager) == CKR_OK);
    CK_MECHANISM ml = {CKM_ML_DSA, NULL, 0};
    CK_BYTE pq[3309];
    CK_ULONG pq_size = sizeof pq;
    CK_OBJECT_HANDLE pqpub = find(second, CKO_PUBLIC_KEY, 3);
    assert(token->C_SignInit(first, &ml, find(first, CKO_PRIVATE_KEY, 3)) == CKR_OK);
    assert(token->C_Sign(first, message, sizeof message, pq, &pq_size) == CKR_OK);
    assert(pq_size == sizeof pq);
    assert(token->C_VerifyInit(second, &ml, pqpub) == CKR_OK);
    assert(token->C_Verify(second, message, sizeof message, pq, pq_size) == CKR_OK);
    pq[0] ^= 1;
    assert(token->C_VerifyInit(second, &ml, pqpub) == CKR_OK);
    assert(token->C_Verify(second, message, sizeof message, pq, pq_size) == CKR_SIGNATURE_INVALID);
    CK_ULONG length = 0;
    assert(token->C_SignInit(first, &ed, signer) == CKR_OK);
    assert(token->C_Sign(first, message, sizeof message, NULL, &length) == CKR_OK && length == 64);
    length = 1;
    assert(token->C_Sign(first, message, sizeof message, signature, &length) == CKR_BUFFER_TOO_SMALL);
    assert(token->C_Sign(first, message, sizeof message, signature, &length) == CKR_OK);
    assert(token->C_VerifyInit(second, &ed, verifier) == CKR_OK);
    assert(token->C_Verify(second, message, sizeof message, signature, length) == CKR_OK);
    CK_BYTE multipart[64];
    CK_ULONG needed = 0;
    assert(token->C_SignInit(first, &ed, signer) == CKR_OK);
    assert(token->C_SignUpdate(first, message, 4) == CKR_OK);
    assert(token->C_SignUpdate(first, message + 4, sizeof message - 4) == CKR_OK);
    assert(token->C_SignFinal(first, NULL, &needed) == CKR_OK && needed == 64);
    needed = 1;
    assert(token->C_SignFinal(first, multipart, &needed) == CKR_BUFFER_TOO_SMALL);
    assert(token->C_SignFinal(first, multipart, &needed) == CKR_OK);
    assert(needed == 64 && memcmp(signature, multipart, 64) == 0);
    assert(token->C_VerifyInit(second, &ed, verifier) == CKR_OK);
    assert(token->C_VerifyUpdate(second, message, 9) == CKR_OK);
    assert(token->C_VerifyUpdate(second, message + 9, sizeof message - 9) == CKR_OK);
    assert(token->C_VerifyFinal(second, multipart, needed) == CKR_OK);
    assert(token->C_VerifyFinal(second, multipart, needed) == CKR_OPERATION_NOT_INITIALIZED);
    signature[0] ^= 1;
    assert(token->C_VerifyInit(second, &ed, verifier) == CKR_OK);
    assert(token->C_Verify(second, message, sizeof message, signature, length) == CKR_SIGNATURE_INVALID);
    CK_RSA_PKCS_OAEP_PARAMS params = {CKM_SHA256, CKG_MGF1_SHA256, CKZ_DATA_SPECIFIED, NULL, 0};
    CK_MECHANISM oaep = {CKM_RSA_PKCS_OAEP, &params, sizeof params};
    CK_ULONG sealed_len = sizeof sealed, opened_len = sizeof opened;
    assert(token->C_EncryptInit(second, &oaep, find(second, CKO_PUBLIC_KEY, 2)) == CKR_OK);
    assert(token->C_Encrypt(second, message, sizeof message, sealed, &sealed_len) == CKR_OK);
    assert(token->C_DecryptInit(first, &oaep, find(first, CKO_PRIVATE_KEY, 2)) == CKR_OK);
    assert(token->C_Decrypt(first, sealed, sealed_len, opened, &opened_len) == CKR_OK);
    assert(opened_len == sizeof message && memcmp(opened, message, opened_len) == 0);
    assert(token->C_SignInit(first, &ed, signer) == CKR_OK);
    sealed[0] ^= 1;
    memset(opened, 0, sizeof opened);
    opened_len = sizeof opened;
    assert(token->C_DecryptInit(second, &oaep, find(second, CKO_PRIVATE_KEY, 2)) == CKR_OK);
    assert(token->C_Decrypt(second, sealed, sealed_len, opened, &opened_len) == CKR_DEVICE_ERROR);
    assert(memcmp(opened, (CK_BYTE[384]){0}, sizeof opened) == 0);
    puts("READY");
    fflush(stdout);
    int change = getchar();
    if (change == 'D') {
        memset(signature, 0, sizeof signature);
        assert(token->C_Sign(first, message, sizeof message, signature, &length) == CKR_DEVICE_ERROR);
        assert(memcmp(signature, (CK_BYTE[64]){0}, 64) == 0);
        puts("OFFLINE");
        fflush(stdout);
        assert(getchar() == 'U');
        assert(token->C_SignInit(first, &ed, signer) == CKR_OK);
        length = sizeof signature;
        assert(token->C_Sign(first, message, sizeof message, signature, &length) == CKR_OK);
        assert(token->C_VerifyInit(second, &ed, verifier) == CKR_OK);
        assert(token->C_Verify(second, message, sizeof message, signature, length) == CKR_OK);
        assert(token->C_SignInit(first, &ed, signer) == CKR_OK);
        puts("RECOVERED");
        fflush(stdout);
        change = getchar();
    }
    assert(change == 'R' || change == 'V');
    memset(signature, 0, sizeof signature);
    assert(token->C_Sign(first, message, sizeof message, signature, &length) ==
           (change == 'V' ? CKR_KEY_CHANGED : CKR_DEVICE_ERROR));
    assert(memcmp(signature, (CK_BYTE[64]){0}, 64) == 0);
    assert(token->C_Logout(second) == CKR_OK);
    assert(token->C_SignInit(first, &ed, signer) == CKR_USER_NOT_LOGGED_IN);
    assert(token->C_CloseAllSessions(1) == CKR_OK);
    assert(token->C_Finalize(NULL) == CKR_OK);
    puts("PASS");
}

from _citadel_token import ffi, lib

table = ffi.new("struct _CK_FUNCTION_LIST *")
table.version = (2, 40)

@ffi.def_extern()
def citadel_table(output):
    output[0] = table
    return 1


import itertools
import json
import os
import re
import threading
from urllib import request, error
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

lock = threading.RLock()
sessions = {}
handles = itertools.count(1)
callbacks = []
initialized = False
credential = None
objects = {}
port = None


def C_GetFunctionList(output):
    if not output:
        return lib.CKR_ARGUMENTS_BAD
    output[0] = table
    return 0


def C_Initialize(args):
    global initialized, port
    if initialized:
        return lib.CKR_CRYPTOKI_ALREADY_INITIALIZED
    if args:
        config = ffi.cast("struct _CK_C_INITIALIZE_ARGS *", args)
        if config.pReserved:
            return lib.CKR_ARGUMENTS_BAD
        if config.CreateMutex or config.DestroyMutex or config.LockMutex or config.UnlockMutex:
            return lib.CKR_CANT_LOCK
    port = int(os.environ["CITADEL_TOKEN_PORT"])
    if not 1 <= port <= 65535:
        return lib.CKR_ARGUMENTS_BAD
    initialized = True
    return 0


def clear_login():
    global credential
    credential = None
    objects.clear()
    for session in sessions.values():
        session.clear()


def C_Finalize(reserved):
    global initialized
    if reserved:
        return lib.CKR_ARGUMENTS_BAD
    clear_login()
    sessions.clear()
    initialized = False
    return 0


def C_GetInfo(info):
    if not info:
        return lib.CKR_ARGUMENTS_BAD
    info[0] = ((2, 40), b"Citadel".ljust(32), 0, b"Citadel local KMS".ljust(32), (0, 1))
    return 0


def array(values, output, count):
    if not count:
        return lib.CKR_ARGUMENTS_BAD
    capacity = count[0]
    count[0] = len(values)
    if output:
        if capacity < len(values):
            return lib.CKR_BUFFER_TOO_SMALL
        for index, value in enumerate(values):
            output[index] = value
    return 0


def C_GetSlotList(present, output, count):
    return array([1], output, count)


def C_GetSlotInfo(slot, info):
    if not info:
        return lib.CKR_ARGUMENTS_BAD
    info[0] = (b"Citadel".ljust(64), b"Citadel".ljust(32), lib.CKF_TOKEN_PRESENT, (0, 0), (0, 1))
    return 0


def C_GetTokenInfo(slot, info):
    if not info:
        return lib.CKR_ARGUMENTS_BAD
    flags = lib.CKF_TOKEN_INITIALIZED | lib.CKF_LOGIN_REQUIRED | lib.CKF_USER_PIN_INITIALIZED | lib.CKF_WRITE_PROTECTED
    info[0] = (b"Citadel".ljust(32), b"Citadel".ljust(32), b"loopback".ljust(16),
               b"0000000000000001", flags, 64, len(sessions), 0, 0, 512, 1,
               *([lib.CK_UNAVAILABLE_INFORMATION] * 4), (0, 0), (0, 1), b" " * 16)
    return 0


mechanisms = {lib.CKM_EDDSA: (255, 255, lib.CKF_SIGN | lib.CKF_VERIFY),
              lib.CKM_RSA_PKCS_OAEP: (3072, 3072, lib.CKF_ENCRYPT | lib.CKF_DECRYPT)}


def C_GetMechanismList(slot, output, count):
    return array(mechanisms, output, count)


def C_GetMechanismInfo(slot, mechanism, info):
    if not info:
        return lib.CKR_ARGUMENTS_BAD
    if mechanism not in mechanisms:
        return lib.CKR_MECHANISM_INVALID
    info[0] = mechanisms[mechanism]
    return 0


def C_OpenSession(slot, flags, application, notify, output):
    if not output:
        return lib.CKR_ARGUMENTS_BAD
    if flags & lib.CKF_RW_SESSION:
        return lib.CKR_TOKEN_WRITE_PROTECTED
    if not flags & lib.CKF_SERIAL_SESSION:
        return lib.CKR_SESSION_PARALLEL_NOT_SUPPORTED
    if len(sessions) >= 64:
        return lib.CKR_SESSION_COUNT
    output[0] = next(handles)
    sessions[output[0]] = {}
    return 0


def C_CloseSession(handle):
    del sessions[handle]
    if not sessions:
        clear_login()
    return 0


def C_CloseAllSessions(slot):
    sessions.clear()
    clear_login()
    return 0


def C_GetSessionInfo(handle, info):
    if not info:
        return lib.CKR_ARGUMENTS_BAD
    state = lib.CKS_RO_USER_FUNCTIONS if credential else lib.CKS_RO_PUBLIC_SESSION
    info[0] = (1, state, lib.CKF_SERIAL_SESSION, 0)
    return 0


class DirectOnly(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def call(token, key, suffix, body=None):
    endpoint = f"http://127.0.0.1:{port}/api/v2/kms/keys/{key}/{suffix}"
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    payload = None if body is None else json.dumps(body).encode()
    direct = request.build_opener(request.ProxyHandler({}), DirectOnly())
    with direct.open(request.Request(endpoint, data=payload, headers=headers), timeout=10) as reply:
        if reply.status != 200:
            raise ValueError()
        return json.loads(reply.read(262144))


def public(token, key, version):
    reply = call(token, key, f"versions/{version}/public-key?format=spki-pem")
    return serialization.load_pem_public_key(reply["public_key_pem"].encode())


def C_Login(handle, user, pin, size):
    global credential
    if user != lib.CKU_USER:
        return lib.CKR_USER_TYPE_INVALID
    if credential:
        return lib.CKR_USER_ALREADY_LOGGED_IN
    if not pin or not 1 <= size <= 512:
        return lib.CKR_PIN_LEN_RANGE
    raw = bytes(ffi.buffer(pin, size))
    if not re.fullmatch(rb"[!-~]+", raw):
        return lib.CKR_PIN_INCORRECT
    token = raw.decode()
    found = {}
    for index, kind in enumerate(("ED25519", "RSA"), 1):
        key = os.environ.get("CITADEL_TOKEN_" + kind)
        if not key:
            continue
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", key):
            return lib.CKR_ARGUMENTS_BAD
        version = os.environ.get("CITADEL_TOKEN_" + kind + "_VERSION", "1")
        if not re.fullmatch(r"[1-9][0-9]{0,9}", version) or int(version) > 4294967295:
            return lib.CKR_ARGUMENTS_BAD
        version = int(version)
        try:
            pub = public(token, key, version)
        except error.HTTPError as failure:
            return lib.CKR_PIN_INCORRECT if failure.code == 401 else lib.CKR_DEVICE_ERROR
        if kind == "ED25519" and not isinstance(pub, ed25519.Ed25519PublicKey):
            return lib.CKR_KEY_TYPE_INCONSISTENT
        if kind == "RSA" and (not isinstance(pub, rsa.RSAPublicKey) or pub.key_size != 3072):
            return lib.CKR_KEY_TYPE_INCONSISTENT
        for private in (True, False):
            found[next(handles)] = (index, key, pub, private, version)
    if not found:
        return lib.CKR_TOKEN_NOT_RECOGNIZED
    objects.update(found)
    credential = token
    return 0


def C_Logout(handle):
    if not credential:
        return lib.CKR_USER_NOT_LOGGED_IN
    clear_login()
    return 0


def number(value):
    return bytes(ffi.buffer(ffi.new("unsigned long *", value)))


def attributes(obj):
    index, key, pub, private, version = obj
    signing = index == 1
    attrs = {
        lib.CKA_CLASS: number(lib.CKO_PRIVATE_KEY if private else lib.CKO_PUBLIC_KEY),
        lib.CKA_KEY_TYPE: number(lib.CKK_EC_EDWARDS if signing else lib.CKK_RSA),
        lib.CKA_ID: bytes([index]), lib.CKA_LABEL: key.encode(),
        lib.CKA_PRIVATE: bytes([private]), lib.CKA_TOKEN: b"\1",
        lib.CKA_SIGN: bytes([private and signing]), lib.CKA_VERIFY: bytes([not private and signing]),
        lib.CKA_DECRYPT: bytes([private and not signing]), lib.CKA_ENCRYPT: bytes([not private and not signing]),
        lib.CKA_EXTRACTABLE: b"\0", lib.CKA_SENSITIVE: bytes([private]),
        lib.CKA_MODIFIABLE: b"\0", lib.CKA_DESTROYABLE: b"\0", lib.CKA_COPYABLE: b"\0",
    }
    if signing:
        attrs[lib.CKA_EC_PARAMS] = bytes.fromhex("06032b6570")
        if not private:
            attrs[lib.CKA_EC_POINT] = b"\x04\x20" + pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    else:
        nums = pub.public_numbers()
        attrs[lib.CKA_MODULUS] = nums.n.to_bytes(384, "big")
        attrs[lib.CKA_PUBLIC_EXPONENT] = nums.e.to_bytes((nums.e.bit_length()+7)//8, "big")
        attrs[lib.CKA_MODULUS_BITS] = number(3072)
    if not private:
        attrs[lib.CKA_PUBLIC_KEY_INFO] = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return attrs


def C_GetAttributeValue(handle, obj, template, count):
    if obj not in objects:
        return lib.CKR_OBJECT_HANDLE_INVALID
    if not template and count:
        return lib.CKR_ARGUMENTS_BAD
    attrs = attributes(objects[obj])
    result = 0
    for index in range(count):
        attr = template[index]
        value = attrs.get(attr.type)
        if value is None:
            attr.ulValueLen = lib.CK_UNAVAILABLE_INFORMATION
            result = lib.CKR_ATTRIBUTE_SENSITIVE if objects[obj][3] and attr.type in (lib.CKA_VALUE, lib.CKA_PRIVATE_EXPONENT) else lib.CKR_ATTRIBUTE_TYPE_INVALID
        elif attr.pValue and attr.ulValueLen < len(value):
            attr.ulValueLen = lib.CK_UNAVAILABLE_INFORMATION
            result = lib.CKR_BUFFER_TOO_SMALL
        else:
            if attr.pValue:
                ffi.memmove(attr.pValue, value, len(value))
            attr.ulValueLen = len(value)
    return result


def C_FindObjectsInit(handle, template, count):
    session = sessions[handle]
    if "find" in session:
        return lib.CKR_OPERATION_ACTIVE
    if count and not template:
        return lib.CKR_ARGUMENTS_BAD
    filters = []
    for index in range(count):
        attr = template[index]
        if not attr.pValue or attr.ulValueLen > 4096:
            return lib.CKR_ARGUMENTS_BAD
        filters.append((attr.type, bytes(ffi.buffer(attr.pValue, attr.ulValueLen))))
    session["find"] = [obj for obj, item in objects.items()
                       if all(attributes(item).get(kind) == value for kind, value in filters)]
    return 0


def C_FindObjects(handle, output, limit, count):
    found = sessions[handle].get("find")
    if found is None:
        return lib.CKR_OPERATION_NOT_INITIALIZED
    if not output or not count:
        return lib.CKR_ARGUMENTS_BAD
    count[0] = min(limit, len(found))
    for index in range(count[0]):
        output[index] = found.pop(0)
    return 0


def C_FindObjectsFinal(handle):
    return 0 if sessions[handle].pop("find", None) is not None else lib.CKR_OPERATION_NOT_INITIALIZED


def begin(operation, handle, mechanism, obj):
    if not credential:
        return lib.CKR_USER_NOT_LOGGED_IN
    if obj not in objects:
        return lib.CKR_KEY_HANDLE_INVALID
    if not mechanism:
        return lib.CKR_ARGUMENTS_BAD
    if "operation" in sessions[handle]:
        return lib.CKR_OPERATION_ACTIVE
    signing = operation in ("Sign", "Verify")
    if mechanism.mechanism != (lib.CKM_EDDSA if signing else lib.CKM_RSA_PKCS_OAEP):
        return lib.CKR_MECHANISM_INVALID
    if signing:
        if mechanism.pParameter or mechanism.ulParameterLen:
            return lib.CKR_MECHANISM_PARAM_INVALID
    else:
        if not mechanism.pParameter or mechanism.ulParameterLen != ffi.sizeof("struct ck_rsa_pkcs_oaep_params"):
            return lib.CKR_MECHANISM_PARAM_INVALID
        params = ffi.cast("struct ck_rsa_pkcs_oaep_params *", mechanism.pParameter)
        if (params.hashAlg, params.mgf, params.source, params.ulSourceDataLen) != (lib.CKM_SHA256, lib.CKG_MGF1_SHA256, lib.CKZ_DATA_SPECIFIED, 0):
            return lib.CKR_MECHANISM_PARAM_INVALID
    index, key, pub, private, version = objects[obj]
    if (index == 1) != signing or private != (operation in ("Sign", "Decrypt")):
        return lib.CKR_KEY_FUNCTION_NOT_PERMITTED
    sessions[handle]["operation"] = (operation, key, pub, version)
    return 0


def append_part(operation, handle, data, size):
    session = sessions[handle]
    if session.get("operation", (None,))[0] != operation:
        return lib.CKR_OPERATION_NOT_INITIALIZED
    parts = session.setdefault("parts", bytearray())
    if (not data and size) or size > 65536 - len(parts):
        del session["operation"], session["parts"]
        return lib.CKR_ARGUMENTS_BAD if not data else lib.CKR_DATA_LEN_RANGE
    if size:
        parts.extend(ffi.buffer(data, size)[:])
    return 0


def finish_parts(operation, handle, output, length):
    session = sessions[handle]
    if session.get("operation", (None,))[0] != operation:
        return lib.CKR_OPERATION_NOT_INITIALIZED
    parts = session.pop("parts", bytearray())
    data = ffi.from_buffer(parts) if parts else ffi.NULL
    result = perform(operation, handle, data, len(parts), output, length)
    if "operation" in session:
        session["parts"] = parts
    return result


def perform(operation, handle, data, size, output, length):
    session = sessions[handle]
    pending = session.get("operation")
    if not pending or pending[0] != operation:
        return lib.CKR_OPERATION_NOT_INITIALIZED
    if "parts" in session:
        return lib.CKR_OPERATION_ACTIVE
    _, key, pub, version = pending
    del session["operation"]
    if not data and size:
        return lib.CKR_ARGUMENTS_BAD
    if size > 65536 or (operation == "Encrypt" and size > 318):
        return lib.CKR_DATA_LEN_RANGE
    if operation == "Decrypt" and size != 384:
        return lib.CKR_ENCRYPTED_DATA_LEN_RANGE
    if operation != "Verify":
        if not length:
            return lib.CKR_ARGUMENTS_BAD
        maximum = {"Sign": 64, "Encrypt": 384, "Decrypt": 318}[operation]
        if not output or length[0] < maximum:
            length[0] = maximum
            session["operation"] = pending
            return lib.CKR_BUFFER_TOO_SMALL if output else 0
    message = bytes(ffi.buffer(data, size)) if size else b""
    if operation == "Verify":
        if not output or length != 64:
            return lib.CKR_SIGNATURE_LEN_RANGE
        try:
            pub.verify(bytes(ffi.buffer(output, length)), message)
        except InvalidSignature:
            return lib.CKR_SIGNATURE_INVALID
        return 0
    if operation == "Sign":
        reply = call(credential, key, "sign-message", {"message_hex": message.hex()})
        if reply["key_id"] != key or reply["key_version"] != version:
            return lib.CKR_KEY_CHANGED
        result = bytes.fromhex(reply["signature_hex"])
        pub.verify(result, message)
    elif operation == "Encrypt":
        result = pub.encrypt(message, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None))
    else:
        reply = call(credential, key, "asymmetric-decrypt", {"key_version": version, "ciphertext_hex": message.hex()})
        result = bytes.fromhex(reply["plaintext_hex"])
    if len(result) > maximum:
        return lib.CKR_DEVICE_ERROR
    ffi.memmove(output, result, len(result))
    length[0] = len(result)
    return 0


def dispatch(name, *args):
    with lock:
        if name in ("C_GetFunctionList", "C_Initialize"):
            return globals()[name](*args)
        if not initialized:
            return lib.CKR_CRYPTOKI_NOT_INITIALIZED
        if name in ("C_GetSlotInfo", "C_GetTokenInfo", "C_GetMechanismList", "C_GetMechanismInfo", "C_OpenSession", "C_CloseAllSessions"):
            if args[0] != 1:
                return lib.CKR_SLOT_ID_INVALID
        elif name not in ("C_GetInfo", "C_Finalize", "C_GetSlotList") and args and args[0] not in sessions:
            return lib.CKR_SESSION_HANDLE_INVALID
        try:
            for operation in ("Sign", "Verify"):
                if name == "C_" + operation + "Update":
                    return append_part(operation, *args)
                if name == "C_" + operation + "Final":
                    return finish_parts(operation, *args)
            for operation in ("Sign", "Verify", "Encrypt", "Decrypt"):
                if name == "C_" + operation + "Init":
                    return begin(operation, *args)
                if name == "C_" + operation:
                    return perform(operation, *args)
            function = globals().get(name)
            return function(*args) if function else lib.CKR_FUNCTION_NOT_SUPPORTED
        except error.HTTPError as failure:
            if failure.code == 401:
                clear_login()
                return lib.CKR_USER_NOT_LOGGED_IN
            return lib.CKR_DEVICE_ERROR
        except Exception:
            return lib.CKR_DEVICE_ERROR


for name, field in ffi.typeof(table[0]).fields:
    if name.startswith("C_"):
        callback = ffi.callback(field.type, lambda *args, name=name: dispatch(name, *args), error=lib.CKR_GENERAL_ERROR)
        callbacks.append(callback)
        setattr(table, name, callback)

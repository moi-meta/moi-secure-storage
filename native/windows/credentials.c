#include "store.h"
#include <windows.h>
#include <wincred.h>
#include <string.h>

static int failure(DWORD code) {
    switch (code) {
        case ERROR_NOT_FOUND: return STORE_MISSING;
        case ERROR_ACCESS_DENIED: return STORE_LOCKED;
        case ERROR_CANCELLED: return STORE_CANCELLED;
        default: return STORE_UNAVAILABLE;
    }
}

int platform_store(int op, const char *name, uint8_t *bytes, int length) {
    WCHAR target[256];
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name, -1, target, 256))
        return STORE_INVALID;
    if (op == STORE_PUT) {
        CREDENTIALW item = {0};
        item.Type = CRED_TYPE_GENERIC;
        item.TargetName = target;
        item.Persist = CRED_PERSIST_LOCAL_MACHINE;
        item.CredentialBlob = bytes;
        item.CredentialBlobSize = (DWORD)length;
        return CredWriteW(&item, 0) ? 0 : failure(GetLastError());
    }
    if (op == STORE_DELETE)
        return CredDeleteW(target, CRED_TYPE_GENERIC, 0) ? 0 : failure(GetLastError());
    PCREDENTIALW found = NULL;
    if (!CredReadW(target, CRED_TYPE_GENERIC, 0, &found)) return failure(GetLastError());
    DWORD n = found->CredentialBlobSize;
    int result = STORE_INVALID;
    if (n > 0 && n <= STORE_LIMIT && found->CredentialBlob) {
        memcpy(bytes, found->CredentialBlob, n);
        result = (int)n;
    }
    if (found->CredentialBlob) store_wipe(found->CredentialBlob, n);
    CredFree(found);
    return result;
}

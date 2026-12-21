#include "store.h"
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>

static int status_code(OSStatus status) {
    switch (status) {
        case errSecSuccess: return 0;
        case errSecItemNotFound: return STORE_MISSING;
        case errSecUserCanceled: return STORE_CANCELLED;
        case errSecAuthFailed:
        case errSecInteractionNotAllowed: return STORE_LOCKED;
        case errSecDecode: return STORE_INVALID;
        default: return STORE_UNAVAILABLE;
    }
}
int platform_store(int op, const char *name, uint8_t *bytes, int length) {
    CFStringRef account = CFStringCreateWithCString(NULL, name, kCFStringEncodingASCII);
    if (!account) return STORE_UNAVAILABLE;
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, CFSTR("org.moi.vault.v1"));
    CFDictionarySetValue(query, kSecAttrAccount, account);
    CFRelease(account);
    int rc = STORE_UNAVAILABLE;
    if (op == STORE_PUT) {
        CFDataRef value = CFDataCreateWithBytesNoCopy(NULL, bytes, length, kCFAllocatorNull);
        if (value) {
            CFMutableDictionaryRef update = CFDictionaryCreateMutable(NULL, 0,
                &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
            CFDictionarySetValue(update, kSecValueData, value);
            OSStatus status = SecItemUpdate(query, update);
            if (status == errSecItemNotFound) {
                CFDictionarySetValue(query, kSecValueData, value);
                status = SecItemAdd(query, NULL);
            }
            rc = status_code(status);
            CFRelease(update);
            CFRelease(value);
        }
    } else if (op == STORE_DELETE) {
        rc = status_code(SecItemDelete(query));
    } else {
        CFTypeRef value = NULL;
        CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
        CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);
        rc = status_code(SecItemCopyMatching(query, &value));
        if (rc == 0) {
            rc = STORE_INVALID;
            if (value && CFGetTypeID(value) == CFDataGetTypeID()) {
                CFIndex n = CFDataGetLength(value);
                if (n > 0 && n <= STORE_LIMIT) {
                    CFDataGetBytes(value, CFRangeMake(0, n), bytes);
                    rc = (int)n;
                }
            }
        }
        if (value) CFRelease(value);
    }
    CFRelease(query);
    return rc;
}

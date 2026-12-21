#include "store.h"
#include <dlfcn.h>
#include <pthread.h>
#include <string.h>

// The distro supplies libsecret. Keep the module resident because it registers
// process-wide GObject types. A missing library or service must fail closed.
static pthread_once_t once = PTHREAD_ONCE_INIT;
static void *(*new_schema)(const char *, int, ...);
static void (*unref_schema)(void *);
static int (*save)(const void *, const char *, const char *, const char *, void *, void **, ...);
static int (*clear)(const void *, void *, void **, ...);
static char *(*lookup)(const void *, void *, void **, ...);
static void (*release)(char *);
static void (*free_error)(void *);
static void *schema;
static void init(void) {
    void *lib = dlopen("libsecret-1.so.0", RTLD_LOCAL | RTLD_NOW);
    if (!lib) return;
    new_schema = dlsym(lib, "secret_schema_new");
    unref_schema = dlsym(lib, "secret_schema_unref");
    save = dlsym(lib, "secret_password_store_sync");
    lookup = dlsym(lib, "secret_password_lookup_sync");
    clear = dlsym(lib, "secret_password_clear_sync");
    release = dlsym(lib, "secret_password_free");
    free_error = dlsym(lib, "g_error_free");
    if (new_schema && unref_schema && save && lookup && clear && release && free_error)
        schema = new_schema("org.moi.vault.v1", 0, "record", 0, NULL);
}

static const char digits[] = "0123456789abcdef";
static int decode(const char *text, uint8_t *bytes) {
    size_t n = strlen(text);
    if (!n || n % 2 || n > STORE_LIMIT * 2) return STORE_INVALID;
    for (size_t i = 0; i < n; i += 2) {
        const char *a = strchr(digits, text[i]);
        const char *b = strchr(digits, text[i+1]);
        if (!a || !b) return STORE_INVALID;
        bytes[i/2] = (uint8_t)((a - digits) * 16 + (b - digits));
    }
    return (int)(n / 2);
}

int platform_store(int op, const char *name, uint8_t *bytes, int length) {
    pthread_once(&once, init);
    if (!schema) return STORE_UNAVAILABLE;
    void *error = NULL;
    int rc;
    if (op == STORE_PUT) {
        char text[STORE_LIMIT * 2 + 1];
        for (int i = 0; i < length; ++i) {
            text[2*i] = digits[bytes[i] >> 4];
            text[2*i+1] = digits[bytes[i] & 15];
        }
        text[2*length] = 0;
        rc = save(schema, NULL, name, text, NULL, &error, "record", name, NULL)
            ? 0 : STORE_UNAVAILABLE;
        store_wipe(text, sizeof text);
    } else if (op == STORE_DELETE) {
        rc = clear(schema, NULL, &error, "record", name, NULL) ? 0 : STORE_MISSING;
    } else {
        char *text = lookup(schema, NULL, &error, "record", name, NULL);
        rc = text ? decode(text, bytes) : STORE_MISSING;
        if (text) release(text);
    }
    if (error) {
        free_error(error);
        return STORE_UNAVAILABLE;
    }
    return rc;
}

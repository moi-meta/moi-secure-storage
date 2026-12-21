#include "moi_plugin.h"
#include "store.h"

static int access_store(int op, const char *name, uint8_t *bytes, int count) {
    if (!name || !bytes || op < STORE_PUT || op > STORE_DELETE ||
        count < 0 || count > STORE_LIMIT || (op == STORE_PUT && count == 0))
        return STORE_INVALID;
    return platform_store(op, name, bytes, count);
}
static void erase(void *bytes) { store_wipe(bytes, STORE_LIMIT); }
static void start(SDL_Window *window) {
    (void)window;
    moi_plugin_bind("moi_vault_access", (void *)access_store);
    moi_plugin_bind("moi_vault_erase", (void *)erase);
}
const MoiPluginV2 moi_moi_secure_storage_plugin = { .init = start };

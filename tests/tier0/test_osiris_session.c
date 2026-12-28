/*
 * Tier 0 tests for Osiris state that has to survive a save load:
 * listener registration across sessions, and the stored database row layout.
 */

#include "test_harness.h"
#include "lua_osiris.h"
#include "osi_db_row.h"

#include <lualib.h>

static void add_listener(lua_State *L, const char *event) {
    lua_pushcfunction(L, lua_ext_osiris_registerlistener);
    lua_pushstring(L, event);
    lua_pushinteger(L, 2);
    lua_pushstring(L, "after");
    luaL_dostring(L, "return function() end");
    lua_call(L, 4, 0);
}

TEST(osiris_reload_keeps_bootstrap_listeners_only) {
    lua_State *L = luaL_newstate();

    add_listener(L, "BootstrapEvent");
    int bootstrap = lua_osiris_get_listener_count();

    /* Three loads. A mod registers EnteredCombat from SessionLoaded each time. */
    for (int load = 0; load < 3; load++) {
        lua_osiris_reset_session_listeners(L);
        ASSERT_EQ(lua_osiris_get_listener_count(), bootstrap);
        add_listener(L, "EnteredCombat");
        ASSERT_EQ(lua_osiris_get_listener_count(), bootstrap + 1);
    }

    OsirisListener *kept = lua_osiris_get_listener(bootstrap - 1);
    ASSERT_STR_EQ(kept->event_name, "BootstrapEvent");
    lua_rawgeti(L, LUA_REGISTRYINDEX, kept->callback_ref);
    ASSERT_TRUE(lua_isfunction(L, -1));

    lua_close(L);
}

TEST(osi_db_row_values_ignore_bytes_after_the_row) {
    uint8_t values[2][0x10] = {{0}};
    uint8_t node[0xA0];

    /* The row ends at +0x24. What follows is unrelated heap data, and the
     * result must not depend on it: +0x90/+0x94 was once read as size/cap. */
    const uint8_t trailing[] = { 0x00, 0x02, 0x7F, 0xFF };
    for (size_t i = 0; i < sizeof(trailing); i++) {
        memset(node, trailing[i], sizeof(node));
        *(void **)(node + 0x10) = values;
        *(uint64_t *)(node + 0x18) = 2;
        *(uint32_t *)(node + 0x20) = 0;

        uint32_t size = 0;
        mach_vm_address_t got =
            osi_db_tuple_values((mach_vm_address_t)(uintptr_t)node, &size);
        ASSERT_TRUE(got == (mach_vm_address_t)(uintptr_t)values);
        ASSERT_EQ(size, 2);
    }
}

void register_osiris_session_tests(void) {
    RUN_TEST(osiris_reload_keeps_bootstrap_listeners_only);
    RUN_TEST(osi_db_row_values_ignore_bytes_after_the_row);
}

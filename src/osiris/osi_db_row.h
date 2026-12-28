/*
 * Layout of a row stored in an Osiris database (the facts list of a CReteDBase).
 */

#ifndef BG3SE_OSI_DB_ROW_H
#define BG3SE_OSI_DB_ROW_H

#include <stdint.h>
#include "../core/safe_memory.h"

/* Locate the value array of a stored fact. The CTuple at listnode+0x10 is
 * { COsiTypedValue *values; uint64 size; uint32 cap }, the same compact form
 * lua_osi_db_delete builds. Checked live on 7398727: 498 of 498 sampled rows.
 * Returns 0 on read failure. */
static inline mach_vm_address_t osi_db_tuple_values(mach_vm_address_t listNode,
                                                    uint32_t *outSize) {
    mach_vm_address_t tuple = listNode + 0x10;
    void *values = NULL;
    *outSize = 0;
    safe_memory_read_u32(tuple + 0x08, outSize);
    safe_memory_read_pointer(tuple, &values);
    return (mach_vm_address_t)values;
}

#endif

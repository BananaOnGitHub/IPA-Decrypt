#ifndef STOCK_DEVICE_HELPER_BRIDGING_HEADER_H
#define STOCK_DEVICE_HELPER_BRIDGING_HEADER_H

#include <stddef.h>
#include <stdint.h>

long sd_mremap_encrypted(void *addr, size_t len, uint32_t cryptid, uint32_t cputype, uint32_t cpusubtype);

#endif

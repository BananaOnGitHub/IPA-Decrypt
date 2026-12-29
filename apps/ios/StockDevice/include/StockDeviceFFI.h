// SPDX-License-Identifier: GPL-3.0-only
#ifndef STOCK_DEVICE_FFI_H
#define STOCK_DEVICE_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Opaque, connected RSD session. Not thread-safe; serialize calls.
typedef struct SdSession SdSession;

/// Every returned string is a heap JSON object and must be released with
/// sd_string_free. Failures use {"ok":false,"error":{"code":...,"message":...}}.
char *sd_version(void);
void sd_string_free(char *value);

char *sd_validate_rppairing(const uint8_t *bytes, size_t len);

char *sd_session_open(const uint8_t *pairing_bytes,
                      size_t pairing_len,
                      const char *hostname,
                      const char *ipv4,
                      uint16_t port,
                      SdSession **out_session);
char *sd_session_diagnostics(const SdSession *session);
char *sd_session_close(SdSession *session);

char *sd_install(SdSession *session,
                 const char *ipa_path,
                 const char *bundle_id,
                 bool upgrade);
char *sd_launch(SdSession *session, const char *bundle_id);
char *sd_list_processes(SdSession *session, const char *bundle_id);
char *sd_read_document(SdSession *session,
                       const char *bundle_id,
                       const char *remote_path,
                       size_t max_bytes);
char *sd_download_document(SdSession *session,
                           const char *bundle_id,
                           const char *remote_path,
                           const char *local_path,
                           uint64_t max_bytes);
char *sd_uninstall(SdSession *session, const char *bundle_id);

#ifdef __cplusplus
}
#endif

#endif

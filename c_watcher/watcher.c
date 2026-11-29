#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#ifndef WINVER
#define WINVER 0x0601
#endif

#include "watcher.h"

#include <windows.h>
#include <winternl.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <strsafe.h>

#include <fcntl.h>
#include <io.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef LABEL_SECURITY_INFORMATION
#define LABEL_SECURITY_INFORMATION 0x00000010L
#endif

#ifndef SYSTEM_MANDATORY_LABEL_NO_WRITE_UP
#define SYSTEM_MANDATORY_LABEL_NO_WRITE_UP 0x1
#endif

#ifndef SYSTEM_MANDATORY_LABEL_NO_READ_UP
#define SYSTEM_MANDATORY_LABEL_NO_READ_UP 0x2
#endif

#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif

#ifndef SystemExtendedHandleInformation
#define SystemExtendedHandleInformation ((SYSTEM_INFORMATION_CLASS)64)
#endif

#define SPIG_SERVICE_ACCOUNT_NAME L"SPIG_SERVICE_ACCOUNT"
#define SPIG_ROOT_DIRECTORY L"C:\\ProgramData\\SPIG"
#define SPIG_QUARANTINE_DIRECTORY L"C:\\ProgramData\\SPIG\\quarantine"
#define SPIG_METADATA_DIRECTORY L"C:\\ProgramData\\SPIG\\metadata"
#define WATCH_BUFFER_SIZE (64U * 1024U)
#define MAGIC_BYTES_LENGTH 16U
#define SHA256_DIGEST_LENGTH 32U
#define UUID_BUFFER_LENGTH 37U
#define OPEN_RETRY_COUNT 5
#define OPEN_RETRY_DELAY_MS 200U

typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_LOCAL {
  PVOID Object;
  ULONG_PTR UniqueProcessId;
  ULONG_PTR HandleValue;
  ULONG GrantedAccess;
  USHORT CreatorBackTraceIndex;
  USHORT ObjectTypeIndex;
  ULONG HandleAttributes;
  ULONG Reserved;
} SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_LOCAL;

typedef struct _SYSTEM_HANDLE_INFORMATION_EX_LOCAL {
  ULONG_PTR NumberOfHandles;
  ULONG_PTR Reserved;
  SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_LOCAL Handles[1];
} SYSTEM_HANDLE_INFORMATION_EX_LOCAL;

typedef NTSTATUS(NTAPI *nt_query_system_information_fn)(
    SYSTEM_INFORMATION_CLASS system_information_class, PVOID system_information,
    ULONG system_information_length, PULONG return_length);

typedef struct string_builder {
  char *data;
  size_t length;
  size_t capacity;
} string_builder_t;

typedef struct file_context {
  wchar_t uuid[UUID_BUFFER_LENGTH];
  const wchar_t *original_path;
  const wchar_t *watched_directory;
  const wchar_t *file_extension;
  bool has_extension;
  ULONGLONG file_size_bytes;
  char magic_bytes_hex[(MAGIC_BYTES_LENGTH * 2U) + 1U];
  bool have_magic_bytes;
  char sha256_hex[(SHA256_DIGEST_LENGTH * 2U) + 1U];
  wchar_t *quarantine_path;
  wchar_t *metadata_path;
  const char *acquisition_method;
  const char *reason_code;
  char reason_detail[512];
  DWORD competing_opener_pid;
  bool have_competing_opener_pid;
  bool acl_restriction_applied;
  bool file_still_accessible;
} file_context_t;

static bool sb_init(string_builder_t *builder) {
  builder->capacity = 512U;
  builder->length = 0U;
  builder->data = (char *)malloc(builder->capacity);
  if (builder->data == NULL) {
    return false;
  }

  builder->data[0] = '\0';
  return true;
}

static void sb_free(string_builder_t *builder) {
  free(builder->data);
  builder->data = NULL;
  builder->length = 0U;
  builder->capacity = 0U;
}

static bool sb_reserve(string_builder_t *builder, size_t additional_length) {
  char *new_buffer = NULL;
  size_t required = 0U;
  size_t new_capacity = 0U;

  if (additional_length > (SIZE_MAX - builder->length - 1U)) {
    return false;
  }

  required = builder->length + additional_length + 1U;
  if (required <= builder->capacity) {
    return true;
  }

  new_capacity = builder->capacity;
  while (new_capacity < required) {
    if (new_capacity > (SIZE_MAX / 2U)) {
      new_capacity = required;
      break;
    }
    new_capacity *= 2U;
  }

  new_buffer = (char *)realloc(builder->data, new_capacity);
  if (new_buffer == NULL) {
    return false;
  }

  builder->data = new_buffer;
  builder->capacity = new_capacity;
  return true;
}

static bool sb_append_len(string_builder_t *builder, const char *text,
                          size_t text_length) {
  if (!sb_reserve(builder, text_length)) {
    return false;
  }

  memcpy(builder->data + builder->length, text, text_length);
  builder->length += text_length;
  builder->data[builder->length] = '\0';
  return true;
}

static bool sb_append(string_builder_t *builder, const char *text) {
  return sb_append_len(builder, text, strlen(text));
}

static bool sb_append_char(string_builder_t *builder, char value) {
  if (!sb_reserve(builder, 1U)) {
    return false;
  }

  builder->data[builder->length] = value;
  builder->length += 1U;
  builder->data[builder->length] = '\0';
  return true;
}

static bool sb_append_u64(string_builder_t *builder, ULONGLONG value) {
  char buffer[64];
  HRESULT hr = StringCchPrintfA(buffer, ARRAYSIZE(buffer), "%llu",
                                (unsigned long long)value);
  if (FAILED(hr)) {
    return false;
  }
  return sb_append(builder, buffer);
}

static bool sb_append_u32(string_builder_t *builder, DWORD value) {
  char buffer[32];
  HRESULT hr =
      StringCchPrintfA(buffer, ARRAYSIZE(buffer), "%lu", (unsigned long)value);
  if (FAILED(hr)) {
    return false;
  }
  return sb_append(builder, buffer);
}

static char *wide_to_utf8_alloc(const wchar_t *value) {
  char *utf8 = NULL;
  int required = 0;

  if (value == NULL) {
    return NULL;
  }

  required = WideCharToMultiByte(CP_UTF8, 0, value, -1, NULL, 0, NULL, NULL);
  if (required <= 0) {
    return NULL;
  }

  utf8 = (char *)malloc((size_t)required);
  if (utf8 == NULL) {
    return NULL;
  }

  if (WideCharToMultiByte(CP_UTF8, 0, value, -1, utf8, required, NULL, NULL) <=
      0) {
    free(utf8);
    return NULL;
  }

  return utf8;
}

static bool sb_append_json_escaped_utf8(string_builder_t *builder,
                                        const char *utf8) {
  const unsigned char *cursor = (const unsigned char *)utf8;

  while (*cursor != '\0') {
    char escape_buffer[8];
    HRESULT hr = S_OK;

    switch (*cursor) {
    case '\\':
      if (!sb_append(builder, "\\\\")) {
        return false;
      }
      break;
    case '"':
      if (!sb_append(builder, "\\\"")) {
        return false;
      }
      break;
    case '\n':
      if (!sb_append(builder, "\\n")) {
        return false;
      }
      break;
    case '\r':
      if (!sb_append(builder, "\\r")) {
        return false;
      }
      break;
    default:
      if (*cursor < 0x20U) {
        hr = StringCchPrintfA(escape_buffer, ARRAYSIZE(escape_buffer),
                              "\\u%04x", (unsigned int)(*cursor));
        if (FAILED(hr) || !sb_append(builder, escape_buffer)) {
          return false;
        }
      } else if (!sb_append_char(builder, (char)*cursor)) {
        return false;
      }
      break;
    }

    ++cursor;
  }

  return true;
}

static bool sb_append_json_string_ascii(string_builder_t *builder,
                                        const char *value) {
  if (!sb_append_char(builder, '"')) {
    return false;
  }
  if (!sb_append_json_escaped_utf8(builder, value != NULL ? value : "")) {
    return false;
  }
  return sb_append_char(builder, '"');
}

static bool sb_append_json_string_wide(string_builder_t *builder,
                                       const wchar_t *value) {
  bool result = false;
  char *utf8 = wide_to_utf8_alloc(value);

  if (utf8 == NULL) {
    return false;
  }

  result = sb_append_json_string_ascii(builder, utf8);
  free(utf8);
  return result;
}

static wchar_t *wcsdup_heap(const wchar_t *value) {
  size_t length = 0U;
  wchar_t *copy = NULL;

  if (value == NULL) {
    return NULL;
  }

  length = wcslen(value);
  copy = (wchar_t *)malloc((length + 1U) * sizeof(wchar_t));
  if (copy == NULL) {
    return NULL;
  }

  memcpy(copy, value, (length + 1U) * sizeof(wchar_t));
  return copy;
}

static wchar_t *normalize_absolute_path(const wchar_t *input_path) {
  DWORD required = 0U;
  wchar_t *buffer = NULL;
  size_t length = 0U;

  required = GetFullPathNameW(input_path, 0U, NULL, NULL);
  if (required == 0U) {
    return NULL;
  }

  buffer = (wchar_t *)malloc((size_t)required * sizeof(wchar_t));
  if (buffer == NULL) {
    return NULL;
  }

  if (GetFullPathNameW(input_path, required, buffer, NULL) == 0U) {
    free(buffer);
    return NULL;
  }

  length = wcslen(buffer);
  while (length > 3U &&
         (buffer[length - 1U] == L'\\' || buffer[length - 1U] == L'/')) {
    buffer[length - 1U] = L'\0';
    --length;
  }

  return buffer;
}

static wchar_t *join_path(const wchar_t *directory, const wchar_t *leaf_name) {
  size_t directory_length = wcslen(directory);
  size_t leaf_length = wcslen(leaf_name);
  bool needs_separator =
      directory_length > 0U && directory[directory_length - 1U] != L'\\';
  size_t total_length =
      directory_length + (needs_separator ? 1U : 0U) + leaf_length + 1U;
  wchar_t *combined = (wchar_t *)malloc(total_length * sizeof(wchar_t));

  if (combined == NULL) {
    return NULL;
  }

  memcpy(combined, directory, directory_length * sizeof(wchar_t));
  if (needs_separator) {
    combined[directory_length] = L'\\';
    memcpy(combined + directory_length + 1U, leaf_name,
           (leaf_length + 1U) * sizeof(wchar_t));
  } else {
    memcpy(combined + directory_length, leaf_name,
           (leaf_length + 1U) * sizeof(wchar_t));
  }

  return combined;
}

static wchar_t *make_extended_path(const wchar_t *path) {
  static const wchar_t prefix[] = L"\\\\?\\";
  static const wchar_t unc_prefix[] = L"\\\\?\\UNC\\";
  size_t path_length = wcslen(path);
  wchar_t *extended = NULL;

  if (wcsncmp(path, prefix, ARRAYSIZE(prefix) - 1U) == 0) {
    return wcsdup_heap(path);
  }

  if (path_length >= 2U && path[0] == L'\\' && path[1] == L'\\') {
    size_t total_length =
        (ARRAYSIZE(unc_prefix) - 1U) + (path_length - 2U) + 1U;
    extended = (wchar_t *)malloc(total_length * sizeof(wchar_t));
    if (extended == NULL) {
      return NULL;
    }
    memcpy(extended, unc_prefix,
           (ARRAYSIZE(unc_prefix) - 1U) * sizeof(wchar_t));
    memcpy(extended + (ARRAYSIZE(unc_prefix) - 1U), path + 2,
           (path_length - 1U) * sizeof(wchar_t));
    return extended;
  }

  extended = (wchar_t *)malloc(((ARRAYSIZE(prefix) - 1U) + path_length + 1U) *
                               sizeof(wchar_t));
  if (extended == NULL) {
    return NULL;
  }

  memcpy(extended, prefix, (ARRAYSIZE(prefix) - 1U) * sizeof(wchar_t));
  memcpy(extended + (ARRAYSIZE(prefix) - 1U), path,
         (path_length + 1U) * sizeof(wchar_t));
  return extended;
}

static void get_timestamp_utc(char timestamp_buffer[25]) {
  SYSTEMTIME system_time;

  GetSystemTime(&system_time);
  (void)StringCchPrintfA(
      timestamp_buffer, 25, "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
      system_time.wYear, system_time.wMonth, system_time.wDay,
      system_time.wHour, system_time.wMinute, system_time.wSecond,
      system_time.wMilliseconds);
}

static void seed_random_once(void) {
  static bool seeded = false;

  if (!seeded) {
    FILETIME file_time;
    ULONGLONG tick_seed = 0ULL;

    GetSystemTimeAsFileTime(&file_time);
    tick_seed =
        ((ULONGLONG)file_time.dwHighDateTime << 32) | file_time.dwLowDateTime;
    srand((unsigned int)(tick_seed ^ (tick_seed >> 32) ^
                         (ULONGLONG)GetCurrentProcessId()));
    seeded = true;
  }
}

static void generate_uuid_v4(wchar_t uuid_buffer[UUID_BUFFER_LENGTH]) {
  BYTE uuid_bytes[16];
  size_t index = 0U;

  seed_random_once();
  for (index = 0U; index < ARRAYSIZE(uuid_bytes); ++index) {
    uuid_bytes[index] = (BYTE)(rand() & 0xFF);
  }

  uuid_bytes[6] = (BYTE)((uuid_bytes[6] & 0x0FU) | 0x40U);
  uuid_bytes[8] = (BYTE)((uuid_bytes[8] & 0x3FU) | 0x80U);

  (void)StringCchPrintfW(
      uuid_buffer, UUID_BUFFER_LENGTH,
      L"%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
      uuid_bytes[0], uuid_bytes[1], uuid_bytes[2], uuid_bytes[3], uuid_bytes[4],
      uuid_bytes[5], uuid_bytes[6], uuid_bytes[7], uuid_bytes[8], uuid_bytes[9],
      uuid_bytes[10], uuid_bytes[11], uuid_bytes[12], uuid_bytes[13],
      uuid_bytes[14], uuid_bytes[15]);
}

static void bytes_to_lower_hex(const BYTE *bytes, size_t byte_count,
                               char *hex_buffer) {
  static const char hex_digits[] = "0123456789abcdef";
  size_t index = 0U;

  for (index = 0U; index < byte_count; ++index) {
    hex_buffer[index * 2U] = hex_digits[(bytes[index] >> 4) & 0x0F];
    hex_buffer[(index * 2U) + 1U] = hex_digits[bytes[index] & 0x0F];
  }

  hex_buffer[byte_count * 2U] = '\0';
}

static const wchar_t *find_extension_component(const wchar_t *path) {
  const wchar_t *last_backslash = wcsrchr(path, L'\\');
  const wchar_t *last_slash = wcsrchr(path, L'/');
  const wchar_t *last_separator = last_backslash;
  const wchar_t *dot = wcsrchr(path, L'.');

  if (last_separator == NULL ||
      (last_slash != NULL && last_slash > last_separator)) {
    last_separator = last_slash;
  }

  if (dot == NULL) {
    return NULL;
  }

  if (last_separator != NULL && dot <= (last_separator + 1)) {
    return NULL;
  }

  return dot + 1;
}

static bool build_quarantine_and_metadata_paths(file_context_t *context) {
  size_t quarantine_length = 0U;
  size_t metadata_length = 0U;
  const wchar_t *extension =
      context->has_extension ? context->file_extension : NULL;
  size_t extension_length = extension != NULL ? wcslen(extension) : 0U;

  quarantine_length = wcslen(SPIG_QUARANTINE_DIRECTORY) + 1U +
                      wcslen(context->uuid) +
                      (extension_length > 0U ? 1U + extension_length : 0U) + 1U;
  if (quarantine_length > MAX_PATH) {
    context->reason_code = "PATH_TOO_LONG";
    (void)StringCchPrintfA(
        context->reason_detail, ARRAYSIZE(context->reason_detail),
        "Constructed quarantine path exceeds MAX_PATH (%lu).",
        (unsigned long)quarantine_length);
    return false;
  }

  metadata_length =
      wcslen(SPIG_METADATA_DIRECTORY) + 1U + wcslen(context->uuid) + 5U + 1U;
  if (metadata_length > MAX_PATH) {
    context->reason_code = "PATH_TOO_LONG";
    (void)StringCchPrintfA(context->reason_detail,
                           ARRAYSIZE(context->reason_detail),
                           "Constructed metadata path exceeds MAX_PATH (%lu).",
                           (unsigned long)metadata_length);
    return false;
  }

  context->quarantine_path =
      (wchar_t *)malloc(quarantine_length * sizeof(wchar_t));
  context->metadata_path = (wchar_t *)malloc(metadata_length * sizeof(wchar_t));
  if (context->quarantine_path == NULL || context->metadata_path == NULL) {
    context->reason_code = "INTERNAL_ERROR";
    (void)StringCchCopyA(context->reason_detail,
                         ARRAYSIZE(context->reason_detail),
                         "Out of memory while constructing quarantine paths.");
    return false;
  }

  if (extension_length > 0U) {
    (void)StringCchPrintfW(context->quarantine_path, quarantine_length,
                           L"%s\\%s.%s", SPIG_QUARANTINE_DIRECTORY,
                           context->uuid, extension);
  } else {
    (void)StringCchPrintfW(context->quarantine_path, quarantine_length,
                           L"%s\\%s", SPIG_QUARANTINE_DIRECTORY, context->uuid);
  }

  (void)StringCchPrintfW(context->metadata_path, metadata_length,
                         L"%s\\%s.json", SPIG_METADATA_DIRECTORY,
                         context->uuid);
  return true;
}

static bool emit_json_line(const char *json_line) {
  size_t length = strlen(json_line);
  return fwrite(json_line, 1U, length, stdout) == length &&
         fwrite("\n", 1U, 1U, stdout) == 1U && fflush(stdout) == 0;
}

static bool append_json_field_separator(string_builder_t *builder,
                                        bool *first_field) {
  if (*first_field) {
    *first_field = false;
    return true;
  }
  return sb_append_char(builder, ',');
}

static bool emit_watcher_ready_message(const wchar_t *watched_directory) {
  string_builder_t builder;
  bool first_field = true;
  char timestamp_buffer[25];
  bool success = false;

  get_timestamp_utc(timestamp_buffer);
  if (!sb_init(&builder)) {
    return false;
  }

  success = sb_append_char(&builder, '{') &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "msg_type") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, "WATCHER_READY") &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "schema_version") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, SPIG_SCHEMA_VERSION) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "timestamp_utc") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, timestamp_buffer) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "watched_directory") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_wide(&builder, watched_directory) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "quarantine_directory") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_wide(&builder, SPIG_QUARANTINE_DIRECTORY) &&
            sb_append_char(&builder, '}');

  if (success) {
    success = emit_json_line(builder.data);
  }

  sb_free(&builder);
  return success;
}

static bool emit_file_detected_message(const file_context_t *context) {
  string_builder_t builder;
  bool first_field = true;
  char timestamp_buffer[25];
  bool success = false;

  get_timestamp_utc(timestamp_buffer);
  if (!sb_init(&builder)) {
    return false;
  }

  success =
      sb_append_char(&builder, '{') &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "msg_type") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_ascii(&builder, "FILE_DETECTED") &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "schema_version") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_ascii(&builder, SPIG_SCHEMA_VERSION) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "timestamp_utc") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_ascii(&builder, timestamp_buffer) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "uuid") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_wide(&builder, context->uuid) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "original_path") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_wide(&builder, context->original_path) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "quarantine_path") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_wide(&builder, context->quarantine_path) &&
      (!context->has_extension ||
       (append_json_field_separator(&builder, &first_field) &&
        sb_append_json_string_ascii(&builder, "file_extension") &&
        sb_append_char(&builder, ':') &&
        sb_append_json_string_wide(&builder, context->file_extension))) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "file_size_bytes") &&
      sb_append_char(&builder, ':') &&
      sb_append_u64(&builder, context->file_size_bytes) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "magic_bytes_hex") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_ascii(&builder, context->magic_bytes_hex) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "sha256_hex") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_ascii(&builder, context->sha256_hex) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "acquisition_method") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_ascii(&builder, context->acquisition_method) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "watched_directory") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_wide(&builder, context->watched_directory) &&
      sb_append_char(&builder, '}');

  if (success) {
    success = emit_json_line(builder.data);
  }

  sb_free(&builder);
  return success;
}

static bool emit_quarantine_failed_message(const file_context_t *context) {
  string_builder_t builder;
  bool first_field = true;
  char timestamp_buffer[25];
  bool success = false;

  get_timestamp_utc(timestamp_buffer);
  if (!sb_init(&builder)) {
    return false;
  }

  success =
      sb_append_char(&builder, '{') &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "msg_type") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_ascii(&builder, "QUARANTINE_FAILED") &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "schema_version") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_ascii(&builder, SPIG_SCHEMA_VERSION) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "timestamp_utc") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_ascii(&builder, timestamp_buffer) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "uuid") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_wide(&builder, context->uuid) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "original_path") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_wide(&builder, context->original_path) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "file_size_bytes") &&
      sb_append_char(&builder, ':') &&
      sb_append_u64(&builder, context->file_size_bytes) &&
      (!context->have_magic_bytes ||
       (append_json_field_separator(&builder, &first_field) &&
        sb_append_json_string_ascii(&builder, "magic_bytes_hex") &&
        sb_append_char(&builder, ':') &&
        sb_append_json_string_ascii(&builder, context->magic_bytes_hex))) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "reason_code") &&
      sb_append_char(&builder, ':') &&
      sb_append_json_string_ascii(&builder, context->reason_code) &&
      (context->reason_detail[0] == '\0' ||
       (append_json_field_separator(&builder, &first_field) &&
        sb_append_json_string_ascii(&builder, "reason_detail") &&
        sb_append_char(&builder, ':') &&
        sb_append_json_string_ascii(&builder, context->reason_detail))) &&
      (!context->have_competing_opener_pid ||
       (append_json_field_separator(&builder, &first_field) &&
        sb_append_json_string_ascii(&builder, "competing_opener_pid") &&
        sb_append_char(&builder, ':') &&
        sb_append_u32(&builder, context->competing_opener_pid))) &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "file_still_accessible") &&
      sb_append_char(&builder, ':') &&
      sb_append(&builder, context->file_still_accessible ? "true" : "false") &&
      append_json_field_separator(&builder, &first_field) &&
      sb_append_json_string_ascii(&builder, "acl_restriction_applied") &&
      sb_append_char(&builder, ':') &&
      sb_append(&builder,
                context->acl_restriction_applied ? "true" : "false") &&
      sb_append_char(&builder, '}');

  if (success) {
    success = emit_json_line(builder.data);
  }

  sb_free(&builder);
  return success;
}

static bool ensure_directory_exists(const wchar_t *path, DWORD *error_code) {
  if (CreateDirectoryW(path, NULL) != 0) {
    return true;
  }

  *error_code = GetLastError();
  return *error_code == ERROR_ALREADY_EXISTS;
}

static bool protect_existing_dacl(const wchar_t *path, DWORD *error_code) {
  PACL existing_dacl = NULL;
  PSECURITY_DESCRIPTOR security_descriptor = NULL;
  DWORD result = GetNamedSecurityInfoW(
      (LPWSTR)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL,
      &existing_dacl, NULL, &security_descriptor);

  if (result != ERROR_SUCCESS) {
    *error_code = result;
    return false;
  }

  result = SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT,
                                 DACL_SECURITY_INFORMATION |
                                     PROTECTED_DACL_SECURITY_INFORMATION,
                                 NULL, NULL, existing_dacl, NULL);
  LocalFree(security_descriptor);

  if (result != ERROR_SUCCESS) {
    *error_code = result;
    return false;
  }

  return true;
}

static bool enable_privilege(const wchar_t *privilege_name, DWORD *error_code) {
  HANDLE token_handle = NULL;
  TOKEN_PRIVILEGES token_privileges;
  LUID luid;
  bool success = false;

  if (!OpenProcessToken(GetCurrentProcess(),
                        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token_handle)) {
    *error_code = GetLastError();
    goto cleanup;
  }

  if (!LookupPrivilegeValueW(NULL, privilege_name, &luid)) {
    *error_code = GetLastError();
    goto cleanup;
  }

  token_privileges.PrivilegeCount = 1;
  token_privileges.Privileges[0].Luid = luid;
  token_privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

  if (!AdjustTokenPrivileges(token_handle, FALSE, &token_privileges,
                             sizeof(token_privileges), NULL, NULL)) {
    *error_code = GetLastError();
    goto cleanup;
  }

  *error_code = GetLastError();
  success = (*error_code == ERROR_SUCCESS);

cleanup:
  if (token_handle != NULL) {
    CloseHandle(token_handle);
  }
  return success;
}

static bool lookup_service_account_sid(PSID *sid_out, DWORD *error_code) {
  DWORD sid_size = 0U;
  DWORD domain_size = 0U;
  SID_NAME_USE sid_name_use;
  wchar_t *domain_buffer = NULL;
  PSID service_sid = NULL;

  (void)LookupAccountNameW(NULL, SPIG_SERVICE_ACCOUNT_NAME, NULL, &sid_size,
                           NULL, &domain_size, &sid_name_use);

  if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || sid_size == 0U) {
    *error_code = GetLastError();
    return false;
  }

  service_sid = (PSID)LocalAlloc(LPTR, sid_size);
  domain_buffer =
      (wchar_t *)LocalAlloc(LPTR, (size_t)domain_size * sizeof(wchar_t));
  if (service_sid == NULL || domain_buffer == NULL) {
    *error_code = ERROR_OUTOFMEMORY;
    LocalFree(service_sid);
    LocalFree(domain_buffer);
    return false;
  }

  if (!LookupAccountNameW(NULL, SPIG_SERVICE_ACCOUNT_NAME, service_sid,
                          &sid_size, domain_buffer, &domain_size,
                          &sid_name_use)) {
    *error_code = GetLastError();
    LocalFree(service_sid);
    LocalFree(domain_buffer);
    return false;
  }

  LocalFree(domain_buffer);
  *sid_out = service_sid;
  return true;
}

static bool convert_string_sid(const wchar_t *sid_string, PSID *sid_out,
                               DWORD *error_code) {
  if (!ConvertStringSidToSidW(sid_string, sid_out)) {
    *error_code = GetLastError();
    return false;
  }
  return true;
}

static bool build_restrictive_dacl(PACL *dacl_out, DWORD *error_code) {
  PSID service_sid = NULL;
  PSID system_sid = NULL;
  PSID everyone_sid = NULL;
  PACL dacl = NULL;
  DWORD dacl_size = 0U;
  bool success = false;

  if (!lookup_service_account_sid(&service_sid, error_code)) {
    goto cleanup;
  }
  if (!convert_string_sid(L"S-1-5-18", &system_sid, error_code)) {
    goto cleanup;
  }
  if (!convert_string_sid(L"S-1-1-0", &everyone_sid, error_code)) {
    goto cleanup;
  }

  dacl_size =
      sizeof(ACL) + (sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD)) +
      GetLengthSid(service_sid) + (sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD)) +
      GetLengthSid(system_sid) + (sizeof(ACCESS_DENIED_ACE) - sizeof(DWORD)) +
      GetLengthSid(everyone_sid);

  dacl = (PACL)LocalAlloc(LPTR, dacl_size);
  if (dacl == NULL) {
    *error_code = ERROR_OUTOFMEMORY;
    goto cleanup;
  }

  if (!InitializeAcl(dacl, dacl_size, ACL_REVISION)) {
    *error_code = GetLastError();
    goto cleanup;
  }

  /* Security-critical: grant the SPIG service account full control before the
     deny ACE so the service can still manipulate quarantined objects while
     later ACEs lock out everyone else. */
  if (!AddAccessAllowedAceEx(dacl, ACL_REVISION, 0, GENERIC_ALL, service_sid)) {
    *error_code = GetLastError();
    goto cleanup;
  }

  /* Security-critical: grant SYSTEM full control before the deny ACE so trusted
     OS maintenance can still access quarantine content while untrusted readers
     are blocked. */
  if (!AddAccessAllowedAceEx(dacl, ACL_REVISION, 0, GENERIC_ALL, system_sid)) {
    *error_code = GetLastError();
    goto cleanup;
  }

  /* Security-critical: explicitly deny Everyone read, write, execute, AND
     delete after trusted allow ACEs so any non-service, non-SYSTEM principal
     cannot decode, reopen, or unlink quarantined files. PATCH(3): DELETE added
     to prevent adversarial unlinking of evidence via a privilege bypass path.
   */
  if (!AddAccessDeniedAceEx(dacl, ACL_REVISION, 0,
                            GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE |
                                DELETE,
                            everyone_sid)) {
    *error_code = GetLastError();
    goto cleanup;
  }

  success = true;
  *dacl_out = dacl;
  dacl = NULL;

cleanup:
  LocalFree(service_sid);
  LocalFree(system_sid);
  LocalFree(everyone_sid);
  LocalFree(dacl);
  return success;
}

static bool build_system_integrity_sacl(PACL *sacl_out, DWORD *error_code) {
  PSID system_integrity_sid = NULL;
  PACL sacl = NULL;
  DWORD acl_size = 0U;
  bool success = false;

  if (!convert_string_sid(L"S-1-16-16384", &system_integrity_sid, error_code)) {
    goto cleanup;
  }

  acl_size = sizeof(ACL) +
             (sizeof(SYSTEM_MANDATORY_LABEL_ACE) - sizeof(DWORD)) +
             GetLengthSid(system_integrity_sid);

  sacl = (PACL)LocalAlloc(LPTR, acl_size);
  if (sacl == NULL) {
    *error_code = ERROR_OUTOFMEMORY;
    goto cleanup;
  }

  if (!InitializeAcl(sacl, acl_size, ACL_REVISION)) {
    *error_code = GetLastError();
    goto cleanup;
  }

  /* Security-critical: mark the object with a System mandatory label so
     lower-integrity processes cannot read or write it even if they somehow
     bypass discretionary ACL checks. */
  if (!AddMandatoryAce(sacl, ACL_REVISION, 0,
                       SYSTEM_MANDATORY_LABEL_NO_WRITE_UP |
                           SYSTEM_MANDATORY_LABEL_NO_READ_UP,
                       system_integrity_sid)) {
    *error_code = GetLastError();
    goto cleanup;
  }

  success = true;
  *sacl_out = sacl;
  sacl = NULL;

cleanup:
  LocalFree(system_integrity_sid);
  LocalFree(sacl);
  return success;
}

static bool apply_restrictive_security(const wchar_t *path, bool *dacl_applied,
                                       DWORD *error_code) {
  PACL dacl = NULL;
  PACL sacl = NULL;
  DWORD result = ERROR_SUCCESS;

  *dacl_applied = false;

  if (!build_restrictive_dacl(&dacl, error_code)) {
    goto cleanup;
  }

  /* Security-critical: replace any inherited DACL with the exact quarantine ACL
     so only the SPIG service account and SYSTEM retain access to the
     quarantined object. */
  result = SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT,
                                 DACL_SECURITY_INFORMATION |
                                     PROTECTED_DACL_SECURITY_INFORMATION,
                                 NULL, NULL, dacl, NULL);
  if (result != ERROR_SUCCESS) {
    *error_code = result;
    goto cleanup;
  }
  *dacl_applied = true;

  if (!enable_privilege(SE_SECURITY_NAME, error_code)) {
    goto cleanup;
  }

  if (!build_system_integrity_sacl(&sacl, error_code)) {
    goto cleanup;
  }

  /* Security-critical: set the SACL integrity label to System so low-integrity
     decoders cannot bypass the discretionary deny ACE and read the file through
     alternate execution paths. */
  result =
      SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT,
                            LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, sacl);
  if (result != ERROR_SUCCESS) {
    *error_code = result;
    goto cleanup;
  }

cleanup:
  LocalFree(dacl);
  LocalFree(sacl);
  return (*dacl_applied && result == ERROR_SUCCESS);
}

static bool initialize_quarantine_layout(DWORD *error_code) {
  DWORD attributes = INVALID_FILE_ATTRIBUTES;
  bool quarantine_dacl_applied = false;

  if (!ensure_directory_exists(SPIG_ROOT_DIRECTORY, error_code)) {
    return false;
  }
  if (!ensure_directory_exists(SPIG_QUARANTINE_DIRECTORY, error_code)) {
    return false;
  }
  if (!ensure_directory_exists(SPIG_METADATA_DIRECTORY, error_code)) {
    return false;
  }

  /* Security-critical: disable inheritance on the SPIG root so permissive
     parent ACEs cannot flow down into quarantine objects and accidentally
     re-expose files. */
  if (!protect_existing_dacl(SPIG_ROOT_DIRECTORY, error_code)) {
    return false;
  }

  attributes = GetFileAttributesW(SPIG_QUARANTINE_DIRECTORY);
  if (attributes == INVALID_FILE_ATTRIBUTES) {
    *error_code = GetLastError();
    return false;
  }

  /* Security-critical: hide the quarantine directory from casual browsing to
     reduce accidental interaction while stronger ACL and integrity controls
     enforce real protection. */
  if (!SetFileAttributesW(SPIG_QUARANTINE_DIRECTORY,
                          attributes | FILE_ATTRIBUTE_HIDDEN |
                              FILE_ATTRIBUTE_SYSTEM)) {
    *error_code = GetLastError();
    return false;
  }

  if (!apply_restrictive_security(SPIG_QUARANTINE_DIRECTORY,
                                  &quarantine_dacl_applied, error_code)) {
    return false;
  }

  return true;
}

static bool verify_same_volume(const wchar_t *watched_directory,
                               DWORD *error_code) {
  wchar_t watched_volume[MAX_PATH];
  wchar_t quarantine_volume[MAX_PATH];

  if (!GetVolumePathNameW(watched_directory, watched_volume,
                          ARRAYSIZE(watched_volume))) {
    *error_code = GetLastError();
    return false;
  }

  if (!GetVolumePathNameW(SPIG_QUARANTINE_DIRECTORY, quarantine_volume,
                          ARRAYSIZE(quarantine_volume))) {
    *error_code = GetLastError();
    return false;
  }

  if (_wcsicmp(watched_volume, quarantine_volume) != 0) {
    *error_code = ERROR_NOT_SAME_DEVICE;
    return false;
  }

  return true;
}

/* Files larger than this are quarantined but not hashed; the scanner rejects
 * them and they stay held. */
#define MAX_HASH_FILE_BYTES (256ULL * 1024ULL * 1024ULL)

/* Extension fallback: a file that LOOKS like an image to Explorer must be
   quarantined even when its magic bytes are unknown or the file is tiny. The
   scanner then reports it as unsupported. */
static bool has_image_extension(const wchar_t *extension) {
  static const wchar_t *const known[] = {
      L"jpg",  L"jpeg", L"jpe",  L"jfif", L"png",  L"gif",  L"bmp",  L"dib",
      L"webp", L"tif",  L"tiff", L"ico",  L"heic", L"heif", L"avif", L"jxl"};
  size_t i = 0U;
  if (extension == NULL) {
    return false;
  }
  if (extension[0] == L'.') {
    extension++;
  }
  for (i = 0U; i < ARRAYSIZE(known); ++i) {
    if (_wcsicmp(extension, known[i]) == 0) {
      return true;
    }
  }
  return false;
}

/* Reject symbolic links, junctions and directories (the handle was opened with
   FILE_FLAG_OPEN_REPARSE_POINT, so a link shows up here instead of being
   followed). */
static bool is_plain_file_handle(HANDLE file_handle, DWORD *error_code) {
  BY_HANDLE_FILE_INFORMATION info;
  if (!GetFileInformationByHandle(file_handle, &info)) {
    *error_code = GetLastError();
    return false;
  }
  if ((info.dwFileAttributes &
       (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0U) {
    *error_code = ERROR_NOT_SUPPORTED;
    return false;
  }
  return true;
}

/* Rename the file that THIS HANDLE refers to. Unlike MoveFileExW(path, ...),
   this cannot move a different object that was swapped into the path after we
   hashed it. The handle must have been opened with DELETE access. Never
   overwrites an existing file. */
static bool rename_handle_to_path(HANDLE file_handle,
                                  const wchar_t *destination_path,
                                  DWORD *error_code) {
  size_t name_bytes = wcslen(destination_path) * sizeof(wchar_t);
  size_t total_bytes =
      offsetof(FILE_RENAME_INFO, FileName) + name_bytes + sizeof(wchar_t);
  FILE_RENAME_INFO *info = NULL;
  bool ok = false;

  if (total_bytes > (size_t)0xFFFF0000U) {
    *error_code = ERROR_FILENAME_EXCED_RANGE;
    return false;
  }
  info = (FILE_RENAME_INFO *)calloc(1U, total_bytes);
  if (info == NULL) {
    *error_code = ERROR_NOT_ENOUGH_MEMORY;
    return false;
  }
  info->ReplaceIfExists = FALSE;
  info->RootDirectory = NULL;
  info->FileNameLength = (DWORD)name_bytes;
  memcpy(info->FileName, destination_path, name_bytes);
  ok = SetFileInformationByHandle(file_handle, FileRenameInfo, info,
                                  (DWORD)total_bytes) != 0;
  if (!ok) {
    *error_code = GetLastError();
  }
  free(info);
  return ok;
}

static bool
read_magic_and_size(HANDLE file_handle, ULONGLONG *file_size_bytes,
                    BYTE magic_bytes[MAGIC_BYTES_LENGTH],
                    char magic_bytes_hex[(MAGIC_BYTES_LENGTH * 2U) + 1U],
                    bool *is_supported_image, DWORD *error_code) {
  LARGE_INTEGER file_size;
  LARGE_INTEGER zero_offset;
  DWORD bytes_read = 0U;

  if (!GetFileSizeEx(file_handle, &file_size) || file_size.QuadPart < 0) {
    *error_code = GetLastError();
    return false;
  }

  *file_size_bytes = (ULONGLONG)file_size.QuadPart;
  zero_offset.QuadPart = 0;
  if (!SetFilePointerEx(file_handle, zero_offset, NULL, FILE_BEGIN)) {
    *error_code = GetLastError();
    return false;
  }

  if (!ReadFile(file_handle, magic_bytes, MAGIC_BYTES_LENGTH, &bytes_read,
                NULL)) {
    *error_code = GetLastError();
    return false;
  }

  if (bytes_read < MAGIC_BYTES_LENGTH) {
    /* Short or empty file: zero-fill so the hex field is always well-formed. */
    memset(magic_bytes + bytes_read, 0, MAGIC_BYTES_LENGTH - bytes_read);
  }
  if (bytes_read != MAGIC_BYTES_LENGTH) {
    bytes_to_lower_hex(magic_bytes, MAGIC_BYTES_LENGTH, magic_bytes_hex);
    *is_supported_image = false;
    return true;
  }

  bytes_to_lower_hex(magic_bytes, MAGIC_BYTES_LENGTH, magic_bytes_hex);
  *is_supported_image =
      (magic_bytes[0] == 0xFFU && magic_bytes[1] == 0xD8U &&
       magic_bytes[2] == 0xFFU) ||
      (memcmp(magic_bytes, "\x89PNG\x0d\x0a\x1a\x0a", 8U) == 0) ||
      (memcmp(magic_bytes, "RIFF", 4U) == 0 &&
       memcmp(magic_bytes + 8U, "WEBP", 4U) == 0) ||
      (memcmp(magic_bytes + 4U, "ftyp", 4U) == 0) ||
      (memcmp(magic_bytes, "GIF87a", 6U) == 0) ||
      (memcmp(magic_bytes, "GIF89a", 6U) == 0) ||
      (magic_bytes[0] == (BYTE)'B' && magic_bytes[1] == (BYTE)'M') ||
      (memcmp(magic_bytes, "II*\0", 4U) == 0) ||
      (memcmp(magic_bytes, "MM\0*", 4U) == 0) ||
      (memcmp(magic_bytes, "\x00\x00\x01\x00", 4U) == 0);

  return true;
}

static bool
compute_sha256_for_handle(HANDLE file_handle,
                          char sha256_hex[(SHA256_DIGEST_LENGTH * 2U) + 1U],
                          char failure_detail[256]) {
  BCRYPT_ALG_HANDLE algorithm_handle = NULL;
  BCRYPT_HASH_HANDLE hash_handle = NULL;
  PUCHAR hash_object = NULL;
  DWORD hash_object_length = 0U;
  DWORD digest_length = 0U;
  DWORD bytes_copied = 0U;
  BYTE digest[SHA256_DIGEST_LENGTH];
  BYTE read_buffer[64U * 1024U];
  DWORD bytes_read = 0U;
  ULONGLONG total_bytes_read = 0ULL;
  LARGE_INTEGER zero_offset;
  NTSTATUS status = STATUS_SUCCESS;
  bool success = false;

  zero_offset.QuadPart = 0;
  if (!SetFilePointerEx(file_handle, zero_offset, NULL, FILE_BEGIN)) {
    (void)StringCchPrintfA(
        failure_detail, 256,
        "Failed to rewind file before hashing (Win32 error %lu).",
        (unsigned long)GetLastError());
    goto cleanup;
  }

  status = BCryptOpenAlgorithmProvider(&algorithm_handle,
                                       BCRYPT_SHA256_ALGORITHM, NULL, 0U);
  if (status != STATUS_SUCCESS) {
    (void)StringCchPrintfA(
        failure_detail, 256,
        "BCryptOpenAlgorithmProvider failed (NTSTATUS 0x%08lx).",
        (unsigned long)status);
    goto cleanup;
  }

  status = BCryptGetProperty(algorithm_handle, BCRYPT_OBJECT_LENGTH,
                             (PUCHAR)&hash_object_length,
                             sizeof(hash_object_length), &bytes_copied, 0U);
  if (status != STATUS_SUCCESS) {
    (void)StringCchPrintfA(
        failure_detail, 256,
        "BCryptGetProperty(BCRYPT_OBJECT_LENGTH) failed (NTSTATUS 0x%08lx).",
        (unsigned long)status);
    goto cleanup;
  }

  status = BCryptGetProperty(algorithm_handle, BCRYPT_HASH_LENGTH,
                             (PUCHAR)&digest_length, sizeof(digest_length),
                             &bytes_copied, 0U);
  if (status != STATUS_SUCCESS || digest_length != SHA256_DIGEST_LENGTH) {
    (void)StringCchPrintfA(failure_detail, 256,
                           "BCryptGetProperty(BCRYPT_HASH_LENGTH) failed or "
                           "returned %lu (NTSTATUS 0x%08lx).",
                           (unsigned long)digest_length, (unsigned long)status);
    goto cleanup;
  }

  hash_object = (PUCHAR)HeapAlloc(GetProcessHeap(), 0U, hash_object_length);
  if (hash_object == NULL) {
    (void)StringCchCopyA(failure_detail, 256,
                         "Out of memory allocating SHA-256 hash object.");
    goto cleanup;
  }

  status = BCryptCreateHash(algorithm_handle, &hash_handle, hash_object,
                            hash_object_length, NULL, 0U, 0U);
  if (status != STATUS_SUCCESS) {
    (void)StringCchPrintfA(failure_detail, 256,
                           "BCryptCreateHash failed (NTSTATUS 0x%08lx).",
                           (unsigned long)status);
    goto cleanup;
  }

  for (;;) {
    if (!ReadFile(file_handle, read_buffer, sizeof(read_buffer), &bytes_read,
                  NULL)) {
      (void)StringCchPrintfA(failure_detail, 256,
                             "ReadFile failed while hashing (Win32 error %lu).",
                             (unsigned long)GetLastError());
      goto cleanup;
    }

    if (bytes_read == 0U) {
      break;
    }

    total_bytes_read += (ULONGLONG)bytes_read;
    status = BCryptHashData(hash_handle, read_buffer, bytes_read, 0U);
    if (status != STATUS_SUCCESS) {
      (void)StringCchPrintfA(failure_detail, 256,
                             "BCryptHashData failed (NTSTATUS 0x%08lx).",
                             (unsigned long)status);
      goto cleanup;
    }
  }

  status = BCryptFinishHash(hash_handle, digest, sizeof(digest), 0U);
  if (status != STATUS_SUCCESS) {
    (void)StringCchPrintfA(failure_detail, 256,
                           "BCryptFinishHash failed (NTSTATUS 0x%08lx).",
                           (unsigned long)status);
    goto cleanup;
  }

  bytes_to_lower_hex(digest, sizeof(digest), sha256_hex);
  (void)total_bytes_read;
  success = true;

cleanup:
  if (hash_handle != NULL) {
    BCryptDestroyHash(hash_handle);
  }
  if (algorithm_handle != NULL) {
    BCryptCloseAlgorithmProvider(algorithm_handle, 0U);
  }
  if (hash_object != NULL) {
    HeapFree(GetProcessHeap(), 0U, hash_object);
  }

  return success;
}

static bool write_all_handle(HANDLE handle, const char *buffer, size_t length,
                             DWORD *error_code) {
  size_t total_written = 0U;

  while (total_written < length) {
    DWORD chunk_written = 0U;
    DWORD chunk_length = (DWORD)((length - total_written) > 0x7FFFFFFFU
                                     ? 0x7FFFFFFFU
                                     : (length - total_written));

    if (!WriteFile(handle, buffer + total_written, chunk_length, &chunk_written,
                   NULL)) {
      *error_code = GetLastError();
      return false;
    }

    if (chunk_written == 0U) {
      *error_code = ERROR_WRITE_FAULT;
      return false;
    }

    total_written += chunk_written;
  }

  return true;
}

static bool write_metadata_file(const file_context_t *context,
                                const char *arrival_timestamp,
                                DWORD *error_code) {
  HANDLE metadata_handle = INVALID_HANDLE_VALUE;
  string_builder_t builder;
  bool first_field = true;
  bool success = false;

  if (!sb_init(&builder)) {
    *error_code = ERROR_OUTOFMEMORY;
    return false;
  }

  success = sb_append_char(&builder, '{') &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "uuid") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_wide(&builder, context->uuid) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "original_path") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_wide(&builder, context->original_path) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "quarantine_path") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_wide(&builder, context->quarantine_path) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "arrival_timestamp") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, arrival_timestamp) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "file_size_bytes") &&
            sb_append_char(&builder, ':') &&
            sb_append_u64(&builder, context->file_size_bytes) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "magic_bytes_hex") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, context->magic_bytes_hex) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "sha256_hex") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, context->sha256_hex) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "scan_state") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, "PENDING") &&
            sb_append_char(&builder, '}');

  if (!success) {
    *error_code = ERROR_OUTOFMEMORY;
    goto cleanup;
  }

  metadata_handle = CreateFileW(context->metadata_path, GENERIC_WRITE, 0U, NULL,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (metadata_handle == INVALID_HANDLE_VALUE) {
    *error_code = GetLastError();
    goto cleanup;
  }

  if (!write_all_handle(metadata_handle, builder.data, builder.length,
                        error_code)) {
    goto cleanup;
  }

  success = true;

cleanup:
  if (metadata_handle != INVALID_HANDLE_VALUE) {
    CloseHandle(metadata_handle);
  }
  sb_free(&builder);
  return success;
}

static DWORD find_competing_opener_pid(const wchar_t *target_path) {
  nt_query_system_information_fn nt_query_system_information = NULL;
  void *buffer = NULL;
  ULONG buffer_length = 1U << 20;
  ULONG return_length = 0U;
  NTSTATUS status = STATUS_SUCCESS;
  DWORD discovered_pid = 0U;
  wchar_t *normalized_target = NULL;
  wchar_t *extended_target = NULL;
  HANDLE current_process = GetCurrentProcess();
  ULONG_PTR index = 0U;

  normalized_target = normalize_absolute_path(target_path);
  if (normalized_target == NULL) {
    goto cleanup;
  }

  extended_target = make_extended_path(normalized_target);
  if (extended_target == NULL) {
    goto cleanup;
  }

  nt_query_system_information = (nt_query_system_information_fn)GetProcAddress(
      GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
  if (nt_query_system_information == NULL) {
    goto cleanup;
  }

  for (;;) {
    buffer = malloc(buffer_length);
    if (buffer == NULL) {
      goto cleanup;
    }

    status = nt_query_system_information(SystemExtendedHandleInformation,
                                         buffer, buffer_length, &return_length);
    if (status == STATUS_INFO_LENGTH_MISMATCH) {
      free(buffer);
      buffer = NULL;
      buffer_length = return_length > buffer_length
                          ? (return_length + (1U << 18))
                          : (buffer_length * 2U);
      continue;
    }
    break;
  }

  if (status != STATUS_SUCCESS) {
    goto cleanup;
  }

  for (index = 0U;
       index < ((SYSTEM_HANDLE_INFORMATION_EX_LOCAL *)buffer)->NumberOfHandles;
       ++index) {
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_LOCAL *entry =
        &((SYSTEM_HANDLE_INFORMATION_EX_LOCAL *)buffer)->Handles[index];
    HANDLE process_handle = NULL;
    HANDLE duplicated_handle = NULL;
    DWORD flags = FILE_NAME_NORMALIZED;

    if ((DWORD)entry->UniqueProcessId == GetCurrentProcessId() ||
        entry->UniqueProcessId == 0U) {
      continue;
    }

    process_handle =
        OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
                    FALSE, (DWORD)entry->UniqueProcessId);
    if (process_handle == NULL) {
      continue;
    }

    if (!DuplicateHandle(process_handle, (HANDLE)(ULONG_PTR)entry->HandleValue,
                         current_process, &duplicated_handle, 0U, FALSE,
                         DUPLICATE_SAME_ACCESS)) {
      CloseHandle(process_handle);
      continue;
    }

    if (GetFileType(duplicated_handle) == FILE_TYPE_DISK) {
      DWORD path_length =
          GetFinalPathNameByHandleW(duplicated_handle, NULL, 0U, flags);
      if (path_length > 0U) {
        wchar_t *candidate_path =
            (wchar_t *)malloc((size_t)path_length * sizeof(wchar_t));
        if (candidate_path != NULL) {
          if (GetFinalPathNameByHandleW(duplicated_handle, candidate_path,
                                        path_length, flags) > 0U &&
              _wcsicmp(candidate_path, extended_target) == 0) {
            discovered_pid = (DWORD)entry->UniqueProcessId;
            free(candidate_path);
            CloseHandle(duplicated_handle);
            CloseHandle(process_handle);
            goto cleanup;
          }
          free(candidate_path);
        }
      }
    }

    CloseHandle(duplicated_handle);
    CloseHandle(process_handle);
  }

cleanup:
  free(normalized_target);
  free(extended_target);
  free(buffer);
  return discovered_pid;
}

static void set_reason_detail_win32(char *buffer, size_t buffer_length,
                                    const char *action, DWORD error_code) {
  (void)StringCchPrintfA(buffer, buffer_length, "%s (Win32 error %lu).", action,
                         (unsigned long)error_code);
}

static const char *reason_code_for_open_error(DWORD error_code) {
  if (error_code == ERROR_SHARING_VIOLATION ||
      error_code == ERROR_LOCK_VIOLATION) {
    return "SHARING_VIOLATION";
  }
  if (error_code == ERROR_FILE_NOT_FOUND ||
      error_code == ERROR_PATH_NOT_FOUND) {
    return "FILE_VANISHED";
  }
  if (error_code == ERROR_DISK_FULL || error_code == ERROR_HANDLE_DISK_FULL ||
      error_code == ERROR_DISK_QUOTA_EXCEEDED) {
    return "QUOTA_EXCEEDED";
  }
  return "INTERNAL_ERROR";
}

static const char *reason_code_for_move_error(DWORD error_code) {
  if (error_code == ERROR_FILE_NOT_FOUND ||
      error_code == ERROR_PATH_NOT_FOUND) {
    return "FILE_VANISHED";
  }
  if (error_code == ERROR_SHARING_VIOLATION ||
      error_code == ERROR_LOCK_VIOLATION) {
    return "SHARING_VIOLATION";
  }
  if (error_code == ERROR_DISK_FULL || error_code == ERROR_HANDLE_DISK_FULL ||
      error_code == ERROR_DISK_QUOTA_EXCEEDED) {
    return "QUOTA_EXCEEDED";
  }
  return "MOVE_FAILED";
}

static const char *reason_code_for_metadata_error(DWORD error_code) {
  if (error_code == ERROR_DISK_FULL || error_code == ERROR_HANDLE_DISK_FULL ||
      error_code == ERROR_DISK_QUOTA_EXCEEDED) {
    return "QUOTA_EXCEEDED";
  }
  return "INTERNAL_ERROR";
}

static void reset_context(file_context_t *context,
                          const wchar_t *watched_directory,
                          const wchar_t *original_path) {
  ZeroMemory(context, sizeof(*context));
  context->original_path = original_path;
  context->watched_directory = watched_directory;
  context->reason_code = "INTERNAL_ERROR";
  context->file_still_accessible = true;
  generate_uuid_v4(context->uuid);
}

static bool hash_or_mark_oversize(HANDLE file_handle, file_context_t *context) {
  if (context->file_size_bytes > MAX_HASH_FILE_BYTES) {
    /* Too large to hash cheaply: quarantine it anyway with an all-zero hash.
       The scanner rejects oversized files and release refuses a zero hash, so
       it stays held. */
    memset(context->sha256_hex, '0', SHA256_DIGEST_LENGTH * 2U);
    context->sha256_hex[SHA256_DIGEST_LENGTH * 2U] = '\0';
    return true;
  }
  return compute_sha256_for_handle(file_handle, context->sha256_hex,
                                   context->reason_detail);
}

static void process_candidate_file(const wchar_t *watched_directory,
                                   const wchar_t *candidate_path) {
  file_context_t context;
  HANDLE exclusive_handle = INVALID_HANDLE_VALUE;
  HANDLE shared_handle = INVALID_HANDLE_VALUE;
  bool is_supported_image = false;
  bool used_fallback_security_path = false;
  bool final_dacl_applied = false;
  bool failure_emitted = false;
  BYTE magic_bytes[MAGIC_BYTES_LENGTH];
  DWORD error_code = ERROR_SUCCESS;
  char arrival_timestamp[25];
  int attempt = 0;

  get_timestamp_utc(arrival_timestamp);
  reset_context(&context, watched_directory, candidate_path);
  context.file_extension = find_extension_component(candidate_path);
  context.has_extension =
      (context.file_extension != NULL && context.file_extension[0] != L'\0');

  {
    DWORD attributes = GetFileAttributesW(candidate_path);
    if (attributes != INVALID_FILE_ATTRIBUTES &&
        (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
      goto cleanup;
    }
  }

  for (attempt = 0; attempt < OPEN_RETRY_COUNT; ++attempt) {
    /* Security-critical: try to seize an exclusive read/write handle
       immediately so Windows Explorer and WIC decoders cannot concurrently open
       and decode the file before quarantine wins the race. */
    exclusive_handle = CreateFileW(
        candidate_path, GENERIC_READ | DELETE, 0U, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (exclusive_handle != INVALID_HANDLE_VALUE) {
      context.acquisition_method = "EXCLUSIVE_OPEN";
      break;
    }

    error_code = GetLastError();
    if (error_code == ERROR_FILE_NOT_FOUND ||
        error_code == ERROR_PATH_NOT_FOUND) {
      context.reason_code = "FILE_VANISHED";
      set_reason_detail_win32(
          context.reason_detail, ARRAYSIZE(context.reason_detail),
          "File disappeared before interception", error_code);
      emit_quarantine_failed_message(&context);
      failure_emitted = true;
      goto cleanup;
    }

    if (error_code != ERROR_SHARING_VIOLATION &&
        error_code != ERROR_LOCK_VIOLATION) {
      context.reason_code = reason_code_for_open_error(error_code);
      set_reason_detail_win32(context.reason_detail,
                              ARRAYSIZE(context.reason_detail),
                              "Exclusive CreateFileW failed", error_code);
      emit_quarantine_failed_message(&context);
      failure_emitted = true;
      goto cleanup;
    }

    if (attempt + 1 < OPEN_RETRY_COUNT) {
      Sleep(OPEN_RETRY_DELAY_MS);
    }
  }

  if (exclusive_handle != INVALID_HANDLE_VALUE) {
    if (!is_plain_file_handle(exclusive_handle, &error_code)) {
      context.reason_code = "INTERNAL_ERROR";
      set_reason_detail_win32(
          context.reason_detail, ARRAYSIZE(context.reason_detail),
          "Reparse point or directory rejected", error_code);
      context.file_still_accessible = true;
      emit_quarantine_failed_message(&context);
      failure_emitted = true;
      goto cleanup;
    }
    if (!read_magic_and_size(exclusive_handle, &context.file_size_bytes,
                             magic_bytes, context.magic_bytes_hex,
                             &is_supported_image, &error_code)) {
      context.reason_code = reason_code_for_open_error(error_code);
      set_reason_detail_win32(context.reason_detail,
                              ARRAYSIZE(context.reason_detail),
                              "Failed to inspect file magic bytes", error_code);
      emit_quarantine_failed_message(&context);
      failure_emitted = true;
      goto cleanup;
    }

    if (!is_supported_image && has_image_extension(context.file_extension)) {
      is_supported_image = true;
    }
    if (!is_supported_image) {
      goto cleanup;
    }

    context.have_magic_bytes = true;
    if (!hash_or_mark_oversize(exclusive_handle, &context)) {
      context.reason_code = "INTERNAL_ERROR";
      emit_quarantine_failed_message(&context);
      failure_emitted = true;
      goto cleanup;
    }

    /* PATCH(1): Do NOT close exclusive_handle here. The handle must remain open
       through MoveFileExW so the kernel can guarantee that the inode being
       renamed is the same object we inspected and hashed. Closing the handle
       before the rename creates a TOCTOU window in which an adversary can
       atomically replace the directory entry. The handle is released in the
       cleanup block below. */

  } else {
    shared_handle =
        CreateFileW(candidate_path, GENERIC_READ | DELETE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (shared_handle == INVALID_HANDLE_VALUE) {
      error_code = GetLastError();
      context.reason_code = "SHARING_VIOLATION";
      set_reason_detail_win32(context.reason_detail,
                              ARRAYSIZE(context.reason_detail),
                              "Exclusive open failed after retry budget and "
                              "fallback shared open also failed",
                              error_code);
      context.competing_opener_pid = find_competing_opener_pid(candidate_path);
      context.have_competing_opener_pid = (context.competing_opener_pid != 0U);
      emit_quarantine_failed_message(&context);
      failure_emitted = true;
      goto cleanup;
    }

    if (!is_plain_file_handle(shared_handle, &error_code)) {

      context.reason_code = "INTERNAL_ERROR";

      set_reason_detail_win32(
          context.reason_detail, ARRAYSIZE(context.reason_detail),
          "Reparse point or directory rejected", error_code);

      context.file_still_accessible = true;

      emit_quarantine_failed_message(&context);

      failure_emitted = true;

      goto cleanup;
    }

    if (!read_magic_and_size(

            shared_handle, &context.file_size_bytes, magic_bytes,
            context.magic_bytes_hex, &is_supported_image, &error_code)) {
      context.reason_code = reason_code_for_open_error(error_code);
      set_reason_detail_win32(context.reason_detail,
                              ARRAYSIZE(context.reason_detail),
                              "Fallback inspection failed", error_code);
      emit_quarantine_failed_message(&context);
      failure_emitted = true;
      goto cleanup;
    }

    if (!is_supported_image && has_image_extension(context.file_extension)) {
      is_supported_image = true;
    }
    if (!is_supported_image) {
      goto cleanup;
    }

    context.have_magic_bytes = true;

    /* Security-critical: once fallback confirms a supported image, clamp the
       original path's ACL and integrity label immediately so new thumbnail
       readers are blocked even without an exclusive lock. */
    if (!apply_restrictive_security(
            candidate_path, &context.acl_restriction_applied, &error_code)) {
      context.reason_code = "ACL_SET_FAILED";
      set_reason_detail_win32(
          context.reason_detail, ARRAYSIZE(context.reason_detail),
          "Failed to apply fallback ACL restriction to original path",
          error_code);
      context.file_still_accessible = !context.acl_restriction_applied;
      emit_quarantine_failed_message(&context);
      failure_emitted = true;
      goto cleanup;
    }

    context.file_still_accessible = false;
    context.acquisition_method = "ACL_RESTRICTED_ONLY";
    used_fallback_security_path = true;

    if (!hash_or_mark_oversize(shared_handle, &context)) {
      context.reason_code = "INTERNAL_ERROR";
      emit_quarantine_failed_message(&context);
      failure_emitted = true;
      goto cleanup;
    }

    /* PATCH(1): Do NOT close shared_handle here. The handle must remain open
       through MoveFileExW to close the TOCTOU window between inspection and
       rename. The handle is released in the cleanup block below. */
  }

  if (!build_quarantine_and_metadata_paths(&context)) {
    context.file_still_accessible = !context.acl_restriction_applied;
    emit_quarantine_failed_message(&context);
    failure_emitted = true;
    goto cleanup;
  }

  /* Security-critical: move the file within the same NTFS volume with
     MOVEFILE_WRITE_THROUGH so quarantine is an atomic rename that removes the
     original pathname before decoders can reopen it. PATCH(1): exclusive_handle
     or shared_handle is still open at this point. On NTFS, MoveFileExW operates
     on the directory entry and succeeds with an open handle to the source; the
     kernel guarantees object identity between the inode we inspected and the
     inode that arrives in the quarantine store. */
  if (!rename_handle_to_path((exclusive_handle != INVALID_HANDLE_VALUE)
                                 ? exclusive_handle
                                 : shared_handle,
                             context.quarantine_path, &error_code)) {
    context.reason_code = reason_code_for_move_error(error_code);
    set_reason_detail_win32(context.reason_detail,
                            ARRAYSIZE(context.reason_detail),
                            "MoveFileExW to quarantine failed", error_code);
    if (context.reason_code != NULL &&
        strcmp(context.reason_code, "SHARING_VIOLATION") == 0) {
      context.competing_opener_pid = find_competing_opener_pid(candidate_path);
      context.have_competing_opener_pid = (context.competing_opener_pid != 0U);
    }
    context.file_still_accessible = !context.acl_restriction_applied;
    emit_quarantine_failed_message(&context);
    failure_emitted = true;
    goto cleanup;
  }

  /* Security-critical: after the atomic move, re-apply the quarantine DACL and
     System label on the new path so the flat quarantine store enforces the same
     deny-read guarantees file-by-file. */
  if (!apply_restrictive_security(context.quarantine_path, &final_dacl_applied,
                                  &error_code)) {
    context.reason_code = "ACL_SET_FAILED";
    set_reason_detail_win32(
        context.reason_detail, ARRAYSIZE(context.reason_detail),
        "Failed to apply quarantine ACL to moved file", error_code);
    context.acl_restriction_applied =
        context.acl_restriction_applied || final_dacl_applied;
    context.file_still_accessible = !context.acl_restriction_applied;
    emit_quarantine_failed_message(&context);
    failure_emitted = true;
    goto cleanup;
  }

  context.acl_restriction_applied = true;
  context.file_still_accessible = false;

  if (!write_metadata_file(&context, arrival_timestamp, &error_code)) {
    context.reason_code = reason_code_for_metadata_error(error_code);
    set_reason_detail_win32(context.reason_detail,
                            ARRAYSIZE(context.reason_detail),
                            "Failed to write metadata JSON", error_code);
    emit_quarantine_failed_message(&context);
    failure_emitted = true;
    goto cleanup;
  }

  emit_file_detected_message(&context);

cleanup:
  if (exclusive_handle != INVALID_HANDLE_VALUE) {
    CloseHandle(exclusive_handle);
  }
  if (shared_handle != INVALID_HANDLE_VALUE) {
    CloseHandle(shared_handle);
  }
  free(context.quarantine_path);
  free(context.metadata_path);

  if (!failure_emitted && used_fallback_security_path) {
    /* The fallback path intentionally leaves the original object restricted
       until after the atomic move or failure handling completes, so no
       restoration happens here. */
  }
}

/* Process every file that is already in the watched folder. Used at startup
   (files that arrived while the watcher was not running) and after a
   notification-buffer overflow (events were dropped). Without it those files
   would stay unscanned and could be rendered. */
static void sweep_existing_files(const wchar_t *watched_directory) {
  wchar_t *pattern = join_path(watched_directory, L"*");
  WIN32_FIND_DATAW find_data;
  HANDLE find_handle = INVALID_HANDLE_VALUE;

  if (pattern == NULL) {
    return;
  }
  find_handle = FindFirstFileW(pattern, &find_data);
  free(pattern);
  if (find_handle == INVALID_HANDLE_VALUE) {
    return;
  }
  do {
    if ((find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0U) {
      wchar_t *full_path = join_path(watched_directory, find_data.cFileName);
      if (full_path != NULL) {
        process_candidate_file(watched_directory, full_path);
        free(full_path);
      }
    }
  } while (FindNextFileW(find_handle, &find_data));
  FindClose(find_handle);
}

int watcher_run(const wchar_t *watched_directory) {
  HANDLE directory_handle = INVALID_HANDLE_VALUE;
  wchar_t *normalized_watched_directory = NULL;
  BYTE *notification_buffer = NULL;
  DWORD error_code = ERROR_SUCCESS;
  int exit_code = EXIT_FAILURE;

  normalized_watched_directory = normalize_absolute_path(watched_directory);
  if (normalized_watched_directory == NULL) {
    fwprintf(stderr, L"Failed to normalize watched directory path.\n");
    goto cleanup;
  }

  if (!verify_same_volume(normalized_watched_directory, &error_code)) {
    fwprintf(
        stderr,
        L"Watched directory must be on the same volume as %ls (error %lu).\n",
        SPIG_QUARANTINE_DIRECTORY, (unsigned long)error_code);
    goto cleanup;
  }

  if (!initialize_quarantine_layout(&error_code)) {
    fwprintf(stderr, L"Failed to initialize quarantine layout (error %lu).\n",
             (unsigned long)error_code);
    goto cleanup;
  }

  directory_handle =
      CreateFileW(normalized_watched_directory, FILE_LIST_DIRECTORY,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                  OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
  if (directory_handle == INVALID_HANDLE_VALUE) {
    fwprintf(stderr,
             L"CreateFileW(FILE_LIST_DIRECTORY) failed for %ls (error %lu).\n",
             normalized_watched_directory, (unsigned long)GetLastError());
    goto cleanup;
  }

  notification_buffer = (BYTE *)malloc(WATCH_BUFFER_SIZE);
  if (notification_buffer == NULL) {
    fwprintf(stderr, L"Out of memory allocating watch buffer.\n");
    goto cleanup;
  }

  if (!emit_watcher_ready_message(normalized_watched_directory)) {
    fwprintf(stderr, L"Failed to emit WATCHER_READY.\n");
    goto cleanup;
  }

  sweep_existing_files(normalized_watched_directory);

  for (;;) {
    DWORD bytes_returned = 0U;
    FILE_NOTIFY_INFORMATION *notification = NULL;

    if (!ReadDirectoryChangesW(
            directory_handle, notification_buffer, WATCH_BUFFER_SIZE, FALSE,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE,
            &bytes_returned, NULL, NULL)) {
      fwprintf(stderr, L"ReadDirectoryChangesW failed (error %lu).\n",
               (unsigned long)GetLastError());
      goto cleanup;
    }

    if (bytes_returned == 0U) {
      /* Buffer overflow: Windows dropped events. Rescan the folder so no file
         is left unscanned. */
      sweep_existing_files(normalized_watched_directory);
      continue;
    }

    notification = (FILE_NOTIFY_INFORMATION *)notification_buffer;
    for (;;) {
      size_t name_length_chars =
          (size_t)(notification->FileNameLength / sizeof(WCHAR));
      wchar_t *leaf_name =
          (wchar_t *)malloc((name_length_chars + 1U) * sizeof(wchar_t));

      if (leaf_name != NULL) {
        wchar_t *full_path = NULL;

        memcpy(leaf_name, notification->FileName,
               name_length_chars * sizeof(WCHAR));
        leaf_name[name_length_chars] = L'\0';

        if (notification->Action == FILE_ACTION_ADDED ||
            notification->Action == FILE_ACTION_RENAMED_NEW_NAME) {
          full_path = join_path(normalized_watched_directory, leaf_name);
          if (full_path != NULL) {
            process_candidate_file(normalized_watched_directory, full_path);
            free(full_path);
          }
        }

        free(leaf_name);
      }

      if (notification->NextEntryOffset == 0U) {
        break;
      }

      notification = (FILE_NOTIFY_INFORMATION *)((BYTE *)notification +
                                                 notification->NextEntryOffset);
    }
  }

cleanup:
  if (directory_handle != INVALID_HANDLE_VALUE) {
    CloseHandle(directory_handle);
  }
  free(notification_buffer);
  free(normalized_watched_directory);
  return exit_code;
}

int wmain(int argc, wchar_t **argv) {
  if (_setmode(_fileno(stdout), _O_BINARY) == -1) {
    fwprintf(stderr, L"Failed to set stdout to binary mode.\n");
    return EXIT_FAILURE;
  }

  (void)setvbuf(stdout, NULL, _IONBF, 0);

  if (argc != 2) {
    fwprintf(stderr, L"Usage: %ls <watched_directory>\n",
             argc > 0 ? argv[0] : L"watcher.exe");
    return EXIT_FAILURE;
  }

  return watcher_run(argv[1]);
}

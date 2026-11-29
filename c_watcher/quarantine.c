#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#ifndef WINVER
#define WINVER 0x0601
#endif

#include <windows.h>
#include <aclapi.h>
#include <accctrl.h>
#include <strsafe.h>
#include <bcrypt.h>
#include <stddef.h>

#include <fcntl.h>
#include <io.h>
#include <stdbool.h>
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

#ifndef UNPROTECTED_DACL_SECURITY_INFORMATION
#define UNPROTECTED_DACL_SECURITY_INFORMATION 0x20000000L
#endif

#define SPIG_SCHEMA_VERSION "1.0"
#define SPIG_SERVICE_ACCOUNT_NAME L"SPIG_SERVICE_ACCOUNT"
#define WRITE_BUFFER_SIZE (64U * 1024U)
#define TIMESTAMP_UTC_LENGTH 25

typedef struct string_builder {
  char *data;
  size_t length;
  size_t capacity;
} string_builder_t;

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

static bool append_json_field_separator(string_builder_t *builder,
                                        bool *first_field) {
  if (*first_field) {
    *first_field = false;
    return true;
  }
  return sb_append_char(builder, ',');
}

static bool emit_json_line(const char *json_line) {
  size_t length = strlen(json_line);
  return fwrite(json_line, 1U, length, stdout) == length &&
         fwrite("\n", 1U, 1U, stdout) == 1U && fflush(stdout) == 0;
}

static void get_timestamp_utc(char timestamp_buffer[TIMESTAMP_UTC_LENGTH]) {
  SYSTEMTIME system_time;

  GetSystemTime(&system_time);
  (void)StringCchPrintfA(
      timestamp_buffer, TIMESTAMP_UTC_LENGTH,
      "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", system_time.wYear,
      system_time.wMonth, system_time.wDay, system_time.wHour,
      system_time.wMinute, system_time.wSecond, system_time.wMilliseconds);
}

static bool
filetime_to_iso8601_utc(const FILETIME *file_time,
                        char timestamp_buffer[TIMESTAMP_UTC_LENGTH]) {
  SYSTEMTIME system_time;
  HRESULT hr = S_OK;

  if (!FileTimeToSystemTime(file_time, &system_time)) {
    return false;
  }

  hr = StringCchPrintfA(timestamp_buffer, TIMESTAMP_UTC_LENGTH,
                        "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                        system_time.wYear, system_time.wMonth, system_time.wDay,
                        system_time.wHour, system_time.wMinute,
                        system_time.wSecond, system_time.wMilliseconds);

  return SUCCEEDED(hr);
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

static void trim_trailing_separators(wchar_t *path) {
  size_t length = 0U;

  if (path == NULL) {
    return;
  }

  length = wcslen(path);
  while (length > 3U &&
         (path[length - 1U] == L'\\' || path[length - 1U] == L'/')) {
    path[length - 1U] = L'\0';
    --length;
  }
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

static wchar_t *get_parent_directory(const wchar_t *path) {
  wchar_t *parent = NULL;
  wchar_t *last_backslash = NULL;
  wchar_t *last_slash = NULL;
  wchar_t *separator = NULL;

  parent = wcsdup_heap(path);
  if (parent == NULL) {
    return NULL;
  }

  trim_trailing_separators(parent);
  last_backslash = wcsrchr(parent, L'\\');
  last_slash = wcsrchr(parent, L'/');
  separator = last_backslash;
  if (last_slash != NULL && (separator == NULL || last_slash > separator)) {
    separator = last_slash;
  }

  if (separator == NULL) {
    free(parent);
    return NULL;
  }

  if (separator == parent + 2U && parent[1] == L':') {
    parent[3] = L'\0';
  } else {
    *separator = L'\0';
  }

  return parent;
}

static wchar_t *
build_metadata_directory_from_quarantine_dir(const wchar_t *quarantine_dir) {
  wchar_t *root_directory = NULL;
  wchar_t *metadata_directory = NULL;

  root_directory = get_parent_directory(quarantine_dir);
  if (root_directory == NULL) {
    return NULL;
  }

  metadata_directory = join_path(root_directory, L"metadata");
  free(root_directory);
  return metadata_directory;
}

static wchar_t *
build_metadata_directory_from_quarantine_file(const wchar_t *quarantine_path) {
  wchar_t *quarantine_dir = NULL;
  wchar_t *metadata_dir = NULL;

  quarantine_dir = get_parent_directory(quarantine_path);
  if (quarantine_dir == NULL) {
    return NULL;
  }

  metadata_dir = build_metadata_directory_from_quarantine_dir(quarantine_dir);
  free(quarantine_dir);
  return metadata_dir;
}

static wchar_t *filename_without_extension_alloc(const wchar_t *filename) {
  const wchar_t *dot = wcsrchr(filename, L'.');
  size_t length = 0U;
  wchar_t *copy = NULL;

  if (dot == NULL || dot == filename) {
    return wcsdup_heap(filename);
  }

  length = (size_t)(dot - filename);
  copy = (wchar_t *)malloc((length + 1U) * sizeof(wchar_t));
  if (copy == NULL) {
    return NULL;
  }

  memcpy(copy, filename, length * sizeof(wchar_t));
  copy[length] = L'\0';
  return copy;
}

static wchar_t *build_metadata_file_path(const wchar_t *metadata_dir,
                                         const wchar_t *uuid) {
  wchar_t filename[MAX_PATH];
  HRESULT hr =
      StringCchPrintfW(filename, ARRAYSIZE(filename), L"%ls.json", uuid);
  if (FAILED(hr)) {
    return NULL;
  }
  return join_path(metadata_dir, filename);
}

static void trim_trailing_line_breaks(wchar_t *text) {
  size_t length = 0U;

  if (text == NULL) {
    return;
  }

  length = wcslen(text);
  while (length > 0U &&
         (text[length - 1U] == L'\r' || text[length - 1U] == L'\n')) {
    text[length - 1U] = L'\0';
    --length;
  }
}

static void set_reason_detail_win32(char *buffer, size_t buffer_count,
                                    const char *prefix, DWORD error_code) {
  LPWSTR message_wide = NULL;
  char *message_utf8 = NULL;
  DWORD message_length = 0U;

  buffer[0] = '\0';
  message_length = FormatMessageW(
      FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
          FORMAT_MESSAGE_IGNORE_INSERTS,
      NULL, error_code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
      (LPWSTR)&message_wide, 0U, NULL);
  if (message_length != 0U && message_wide != NULL) {
    trim_trailing_line_breaks(message_wide);
    message_utf8 = wide_to_utf8_alloc(message_wide);
  }

  if (message_utf8 != NULL && message_utf8[0] != '\0') {
    (void)StringCchPrintfA(buffer, buffer_count, "%s (Win32 error %lu: %s)",
                           prefix, (unsigned long)error_code, message_utf8);
  } else {
    (void)StringCchPrintfA(buffer, buffer_count, "%s (Win32 error %lu)", prefix,
                           (unsigned long)error_code);
  }

  free(message_utf8);
  if (message_wide != NULL) {
    LocalFree(message_wide);
  }
}

static bool emit_operation_success(const char *operation, const wchar_t *uuid,
                                   const wchar_t *quarantine_path) {
  string_builder_t builder;
  bool first_field = true;
  char timestamp_utc[TIMESTAMP_UTC_LENGTH];
  bool success = false;

  get_timestamp_utc(timestamp_utc);
  if (!sb_init(&builder)) {
    return false;
  }

  success = sb_append_char(&builder, '{') &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "msg_type") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, "OPERATION_SUCCESS") &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "schema_version") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, SPIG_SCHEMA_VERSION) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "timestamp_utc") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, timestamp_utc) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "operation") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, operation) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "uuid") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_wide(&builder, uuid) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "quarantine_path") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_wide(&builder, quarantine_path) &&
            sb_append_char(&builder, '}');

  if (success) {
    success = emit_json_line(builder.data);
  }

  sb_free(&builder);
  return success;
}

static bool emit_operation_failed(const char *operation, const wchar_t *uuid,
                                  const wchar_t *quarantine_path,
                                  const char *reason_code,
                                  const char *reason_detail,
                                  DWORD win32_error) {
  string_builder_t builder;
  bool first_field = true;
  char timestamp_utc[TIMESTAMP_UTC_LENGTH];
  bool success = false;

  get_timestamp_utc(timestamp_utc);
  if (!sb_init(&builder)) {
    return false;
  }

  success = sb_append_char(&builder, '{') &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "msg_type") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, "OPERATION_FAILED") &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "schema_version") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, SPIG_SCHEMA_VERSION) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "timestamp_utc") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, timestamp_utc) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "operation") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, operation) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "uuid") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_wide(&builder, uuid) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "quarantine_path") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_wide(&builder, quarantine_path) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "reason_code") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, reason_code) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "reason_detail") &&
            sb_append_char(&builder, ':') &&
            sb_append_json_string_ascii(&builder, reason_detail) &&
            append_json_field_separator(&builder, &first_field) &&
            sb_append_json_string_ascii(&builder, "win32_error") &&
            sb_append_char(&builder, ':') &&
            sb_append_u32(&builder, win32_error) &&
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

static bool duplicate_sid_alloc(PSID source_sid, PSID *sid_out,
                                DWORD *error_code) {
  DWORD sid_length = 0U;
  PSID sid_copy = NULL;

  sid_length = GetLengthSid(source_sid);
  sid_copy = (PSID)LocalAlloc(LPTR, sid_length);
  if (sid_copy == NULL) {
    *error_code = ERROR_OUTOFMEMORY;
    return false;
  }

  if (!CopySid(sid_length, sid_copy, source_sid)) {
    *error_code = GetLastError();
    LocalFree(sid_copy);
    return false;
  }

  *sid_out = sid_copy;
  return true;
}

static bool get_current_process_user_sid(PSID *sid_out, DWORD *error_code) {
  HANDLE token_handle = NULL;
  PTOKEN_USER token_user = NULL;
  DWORD required_length = 0U;
  bool success = false;

  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token_handle)) {
    *error_code = GetLastError();
    goto cleanup;
  }

  (void)GetTokenInformation(token_handle, TokenUser, NULL, 0U,
                            &required_length);
  if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required_length == 0U) {
    *error_code = GetLastError();
    goto cleanup;
  }

  token_user = (PTOKEN_USER)LocalAlloc(LPTR, required_length);
  if (token_user == NULL) {
    *error_code = ERROR_OUTOFMEMORY;
    goto cleanup;
  }

  if (!GetTokenInformation(token_handle, TokenUser, token_user, required_length,
                           &required_length)) {
    *error_code = GetLastError();
    goto cleanup;
  }

  success = duplicate_sid_alloc(token_user->User.Sid, sid_out, error_code);

cleanup:
  if (token_user != NULL) {
    LocalFree(token_user);
  }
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
  DWORD lookup_error = ERROR_SUCCESS;

  (void)LookupAccountNameW(NULL, SPIG_SERVICE_ACCOUNT_NAME, NULL, &sid_size,
                           NULL, &domain_size, &sid_name_use);
  lookup_error = GetLastError();

  if (lookup_error == ERROR_NONE_MAPPED) {
    return get_current_process_user_sid(sid_out, error_code);
  }

  if (lookup_error != ERROR_INSUFFICIENT_BUFFER || sid_size == 0U) {
    *error_code = lookup_error;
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
    lookup_error = GetLastError();
    LocalFree(service_sid);
    LocalFree(domain_buffer);

    if (lookup_error == ERROR_NONE_MAPPED) {
      return get_current_process_user_sid(sid_out, error_code);
    }

    *error_code = lookup_error;
    return false;
  }

  LocalFree(domain_buffer);
  *sid_out = service_sid;
  return true;
}

static bool create_well_known_sid_alloc(WELL_KNOWN_SID_TYPE sid_type,
                                        PSID *sid_out, DWORD *error_code) {
  DWORD sid_size = SECURITY_MAX_SID_SIZE;
  PSID sid = (PSID)LocalAlloc(LPTR, sid_size);

  if (sid == NULL) {
    *error_code = ERROR_OUTOFMEMORY;
    return false;
  }

  if (!CreateWellKnownSid(sid_type, NULL, sid, &sid_size)) {
    *error_code = GetLastError();
    LocalFree(sid);
    return false;
  }

  *sid_out = sid;
  return true;
}

static PSID ace_sid_from_header(const ACE_HEADER *ace_header) {
  switch (ace_header->AceType) {
  case ACCESS_ALLOWED_ACE_TYPE:
    return (PSID) & ((const ACCESS_ALLOWED_ACE *)ace_header)->SidStart;
  case ACCESS_DENIED_ACE_TYPE:
    return (PSID) & ((const ACCESS_DENIED_ACE *)ace_header)->SidStart;
  default:
    return NULL;
  }
}

static bool append_matching_ace(PACL destination_acl, PACL source_acl,
                                UCHAR expected_type, PSID expected_sid,
                                DWORD *error_code) {
  DWORD index = 0U;

  for (index = 0U; index < source_acl->AceCount; ++index) {
    LPVOID ace = NULL;
    ACE_HEADER *ace_header = NULL;
    PSID ace_sid = NULL;

    if (!GetAce(source_acl, index, &ace)) {
      *error_code = GetLastError();
      return false;
    }

    ace_header = (ACE_HEADER *)ace;
    ace_sid = ace_sid_from_header(ace_header);
    if (ace_header->AceType == expected_type && ace_sid != NULL &&
        EqualSid(ace_sid, expected_sid)) {
      if (!AddAce(destination_acl, ACL_REVISION, MAXDWORD, ace,
                  ace_header->AceSize)) {
        *error_code = GetLastError();
        return false;
      }
      return true;
    }
  }

  *error_code = ERROR_INVALID_ACL;
  return false;
}

static bool reorder_quarantine_acl(PACL constructed_acl, PSID service_sid,
                                   PSID system_sid, PSID everyone_sid,
                                   PACL *ordered_acl_out, DWORD *error_code) {
  PACL ordered_acl = NULL;

  if (constructed_acl == NULL || constructed_acl->AceCount != 3U) {
    *error_code = ERROR_INVALID_ACL;
    return false;
  }

  ordered_acl = (PACL)LocalAlloc(LPTR, constructed_acl->AclSize);
  if (ordered_acl == NULL) {
    *error_code = ERROR_OUTOFMEMORY;
    return false;
  }

  if (!InitializeAcl(ordered_acl, constructed_acl->AclSize, ACL_REVISION)) {
    *error_code = GetLastError();
    LocalFree(ordered_acl);
    return false;
  }

  /* Security-critical: place the service-account allow ACE first so the trusted
     SPIG service can complete release/delete/list operations before any broad
     deny ACE is evaluated. */
  if (!append_matching_ace(ordered_acl, constructed_acl,
                           ACCESS_ALLOWED_ACE_TYPE, service_sid, error_code)) {
    LocalFree(ordered_acl);
    return false;
  }

  /* Security-critical: keep SYSTEM's full-control allow ACE second so the
     operating system retains equivalent trusted access to quarantine content
     for maintenance and recovery scenarios. */
  if (!append_matching_ace(ordered_acl, constructed_acl,
                           ACCESS_ALLOWED_ACE_TYPE, system_sid, error_code)) {
    LocalFree(ordered_acl);
    return false;
  }

  /* Security-critical: append the explicit Everyone deny ACE last so untrusted
     principals are blocked while the two trusted principals above still receive
     the access they need. */
  if (!append_matching_ace(ordered_acl, constructed_acl, ACCESS_DENIED_ACE_TYPE,
                           everyone_sid, error_code)) {
    LocalFree(ordered_acl);
    return false;
  }

  *ordered_acl_out = ordered_acl;
  return true;
}

static bool build_restrictive_dacl(PACL *dacl_out, DWORD *error_code) {
  PSID service_sid = NULL;
  PSID system_sid = NULL;
  PSID everyone_sid = NULL;
  PACL constructed_acl = NULL;
  PACL ordered_acl = NULL;
  EXPLICIT_ACCESSW explicit_access[3];
  DWORD set_entries_result = ERROR_SUCCESS;
  bool success = false;

  ZeroMemory(explicit_access, sizeof(explicit_access));

  if (!lookup_service_account_sid(&service_sid, error_code)) {
    goto cleanup;
  }
  if (!create_well_known_sid_alloc(WinLocalSystemSid, &system_sid,
                                   error_code)) {
    goto cleanup;
  }
  if (!create_well_known_sid_alloc(WinWorldSid, &everyone_sid, error_code)) {
    goto cleanup;
  }

  /* Security-critical: grant the SPIG service account full control and mark the
     ACE as non-inheritable so new files never inherit a permissive ACL from the
     directory. */
  explicit_access[0].grfAccessPermissions = GENERIC_ALL;
  explicit_access[0].grfAccessMode = GRANT_ACCESS;
  explicit_access[0].grfInheritance = NO_INHERITANCE;
  explicit_access[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
  explicit_access[0].Trustee.TrusteeType = TRUSTEE_IS_USER;
  explicit_access[0].Trustee.ptstrName = (LPWSTR)service_sid;

  /* Security-critical: grant LocalSystem full control with no inheritance so
     trusted OS code keeps access without creating extra inherited ACEs on
     future quarantine files. */
  explicit_access[1].grfAccessPermissions = GENERIC_ALL;
  explicit_access[1].grfAccessMode = GRANT_ACCESS;
  explicit_access[1].grfInheritance = NO_INHERITANCE;
  explicit_access[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
  explicit_access[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
  explicit_access[1].Trustee.ptstrName = (LPWSTR)system_sid;

  /* Security-critical: deny Everyone read, write, execute, AND delete with a
     non-inheritable ACE so untrusted principals cannot decode, reopen, or
     unlink quarantined files even via a privilege bypass path. PATCH(3): DELETE
     added to close the evidence-unlinking vector identified in the security
     review. */
  explicit_access[2].grfAccessPermissions =
      GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | DELETE;
  explicit_access[2].grfAccessMode = DENY_ACCESS;
  explicit_access[2].grfInheritance = NO_INHERITANCE;
  explicit_access[2].Trustee.TrusteeForm = TRUSTEE_IS_SID;
  explicit_access[2].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
  explicit_access[2].Trustee.ptstrName = (LPWSTR)everyone_sid;

  set_entries_result = SetEntriesInAclW(
      ARRAYSIZE(explicit_access), explicit_access, NULL, &constructed_acl);
  if (set_entries_result != ERROR_SUCCESS) {
    *error_code = set_entries_result;
    goto cleanup;
  }

  if (!reorder_quarantine_acl(constructed_acl, service_sid, system_sid,
                              everyone_sid, &ordered_acl, error_code)) {
    goto cleanup;
  }

  *dacl_out = ordered_acl;
  ordered_acl = NULL;
  success = true;

cleanup:
  if (service_sid != NULL) {
    LocalFree(service_sid);
  }
  if (system_sid != NULL) {
    LocalFree(system_sid);
  }
  if (everyone_sid != NULL) {
    LocalFree(everyone_sid);
  }
  if (constructed_acl != NULL) {
    LocalFree(constructed_acl);
  }
  if (ordered_acl != NULL) {
    LocalFree(ordered_acl);
  }
  return success;
}

static bool build_system_integrity_sacl(PACL *sacl_out, DWORD *error_code) {
  PSID system_integrity_sid = NULL;
  PACL sacl = NULL;
  DWORD acl_size = 0U;
  bool success = false;

  if (!create_well_known_sid_alloc(WinSystemLabelSid, &system_integrity_sid,
                                   error_code)) {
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

  /* Security-critical: add a System mandatory label ACE so Medium- and
     Low-integrity processes cannot read or write quarantine objects even if a
     discretionary ACL is misconfigured later. */
  if (!AddMandatoryAce(sacl, ACL_REVISION, 0,
                       SYSTEM_MANDATORY_LABEL_NO_WRITE_UP |
                           SYSTEM_MANDATORY_LABEL_NO_READ_UP,
                       system_integrity_sid)) {
    *error_code = GetLastError();
    goto cleanup;
  }

  *sacl_out = sacl;
  sacl = NULL;
  success = true;

cleanup:
  if (system_integrity_sid != NULL) {
    LocalFree(system_integrity_sid);
  }
  if (sacl != NULL) {
    LocalFree(sacl);
  }
  return success;
}

static bool apply_restrictive_dacl_only(const wchar_t *path,
                                        DWORD *error_code) {
  PACL dacl = NULL;
  DWORD result = ERROR_SUCCESS;
  bool success = false;

  if (!build_restrictive_dacl(&dacl, error_code)) {
    goto cleanup;
  }

  /* Security-critical: replace any inherited DACL with the exact three-entry
     quarantine ACL and protect it from inheritance so no extra allow ACEs or
     CREATOR OWNER ACEs can flow onto the directory. */
  result = SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT,
                                 DACL_SECURITY_INFORMATION |
                                     PROTECTED_DACL_SECURITY_INFORMATION,
                                 NULL, NULL, dacl, NULL);
  if (result != ERROR_SUCCESS) {
    *error_code = result;
    goto cleanup;
  }

  success = true;

cleanup:
  if (dacl != NULL) {
    LocalFree(dacl);
  }
  return success;
}

static bool apply_system_integrity_label(const wchar_t *path,
                                         DWORD *error_code) {
  PACL sacl = NULL;
  DWORD result = ERROR_SUCCESS;
  bool success = false;

  if (!enable_privilege(SE_SECURITY_NAME, error_code)) {
    goto cleanup;
  }

  if (!build_system_integrity_sacl(&sacl, error_code)) {
    goto cleanup;
  }

  /* Security-critical: write the System integrity label into the SACL so
     mandatory integrity control is enforced before the DACL during access
     checks. */
  result =
      SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT,
                            LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, sacl);
  if (result != ERROR_SUCCESS) {
    *error_code = result;
    goto cleanup;
  }

  success = true;

cleanup:
  if (sacl != NULL) {
    LocalFree(sacl);
  }
  return success;
}

static bool apply_restrictive_security(const wchar_t *path, DWORD *error_code) {
  if (!apply_restrictive_dacl_only(path, error_code)) {
    return false;
  }

  if (!apply_system_integrity_label(path, error_code)) {
    return false;
  }

  return true;
}

static bool set_hidden_system_attributes(const wchar_t *path,
                                         DWORD *error_code) {
  DWORD attributes = GetFileAttributesW(path);
  if (attributes == INVALID_FILE_ATTRIBUTES) {
    *error_code = GetLastError();
    return false;
  }

  if (!SetFileAttributesW(path, attributes | FILE_ATTRIBUTE_HIDDEN |
                                    FILE_ATTRIBUTE_SYSTEM)) {
    *error_code = GetLastError();
    return false;
  }

  return true;
}

static bool harden_existing_quarantine_files(const wchar_t *quarantine_dir,
                                             DWORD *error_code) {
  WIN32_FIND_DATAW find_data;
  HANDLE find_handle = INVALID_HANDLE_VALUE;
  wchar_t *search_pattern = NULL;
  bool success = false;

  search_pattern = join_path(quarantine_dir, L"*");
  if (search_pattern == NULL) {
    *error_code = ERROR_OUTOFMEMORY;
    goto cleanup;
  }

  find_handle = FindFirstFileW(search_pattern, &find_data);
  if (find_handle == INVALID_HANDLE_VALUE) {
    *error_code = GetLastError();
    if (*error_code == ERROR_FILE_NOT_FOUND) {
      success = true;
    }
    goto cleanup;
  }

  do {
    wchar_t *entry_path = NULL;

    if (wcscmp(find_data.cFileName, L".") == 0 ||
        wcscmp(find_data.cFileName, L"..") == 0) {
      continue;
    }
    if ((find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
      continue;
    }

    entry_path = join_path(quarantine_dir, find_data.cFileName);
    if (entry_path == NULL) {
      *error_code = ERROR_OUTOFMEMORY;
      goto cleanup;
    }

    if (!apply_restrictive_security(entry_path, error_code)) {
      free(entry_path);
      goto cleanup;
    }

    free(entry_path);
  } while (FindNextFileW(find_handle, &find_data) != 0);

  *error_code = GetLastError();
  success = (*error_code == ERROR_NO_MORE_FILES);

cleanup:
  if (find_handle != INVALID_HANDLE_VALUE) {
    FindClose(find_handle);
  }
  free(search_pattern);
  return success;
}

static char *read_entire_file_utf8(const wchar_t *path) {
  HANDLE file_handle = INVALID_HANDLE_VALUE;
  LARGE_INTEGER file_size;
  DWORD bytes_read = 0U;
  char *buffer = NULL;

  file_size.QuadPart = 0;
  file_handle =
      CreateFileW(path, GENERIC_READ,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (file_handle == INVALID_HANDLE_VALUE) {
    goto cleanup;
  }

  if (!GetFileSizeEx(file_handle, &file_size) || file_size.QuadPart < 0) {
    goto cleanup;
  }

  if ((ULONGLONG)file_size.QuadPart > (ULONGLONG)(16U * 1024U * 1024U)) {
    goto cleanup;
  }

  buffer = (char *)malloc((size_t)file_size.QuadPart + 1U);
  if (buffer == NULL) {
    goto cleanup;
  }

  if (file_size.QuadPart != 0) {
    if (!ReadFile(file_handle, buffer, (DWORD)file_size.QuadPart, &bytes_read,
                  NULL)) {
      free(buffer);
      buffer = NULL;
      goto cleanup;
    }
    if ((LONGLONG)bytes_read != file_size.QuadPart) {
      free(buffer);
      buffer = NULL;
      goto cleanup;
    }
  }

  buffer[(size_t)file_size.QuadPart] = '\0';

cleanup:
  if (file_handle != INVALID_HANDLE_VALUE) {
    CloseHandle(file_handle);
  }
  return buffer;
}

static char *extract_scan_state_json_string(const char *json_text) {
  static const char key[] = "\"scan_state\"";
  const char *key_position = NULL;
  const char *cursor = NULL;
  const char *value_start = NULL;
  const char *value_end = NULL;
  size_t value_length = 0U;
  char *scan_state = NULL;

  if (json_text == NULL) {
    return NULL;
  }

  key_position = strstr(json_text, key);
  if (key_position == NULL) {
    return NULL;
  }

  cursor = key_position + (ARRAYSIZE(key) - 1U);
  while (*cursor == ' ' || *cursor == '\t' || *cursor == '\r' ||
         *cursor == '\n') {
    ++cursor;
  }
  if (*cursor != ':') {
    return NULL;
  }
  ++cursor;

  while (*cursor == ' ' || *cursor == '\t' || *cursor == '\r' ||
         *cursor == '\n') {
    ++cursor;
  }
  if (*cursor != '"') {
    return NULL;
  }
  ++cursor;
  value_start = cursor;

  while (*cursor != '\0') {
    if (*cursor == '"' && (cursor == value_start || cursor[-1] != '\\')) {
      value_end = cursor;
      break;
    }
    ++cursor;
  }

  if (value_end == NULL) {
    return NULL;
  }

  value_length = (size_t)(value_end - value_start);
  scan_state = (char *)malloc(value_length + 1U);
  if (scan_state == NULL) {
    return NULL;
  }

  memcpy(scan_state, value_start, value_length);
  scan_state[value_length] = '\0';
  return scan_state;
}

static char *read_scan_state_from_metadata(const wchar_t *metadata_path) {
  char *json_text = NULL;
  char *scan_state = NULL;

  json_text = read_entire_file_utf8(metadata_path);
  if (json_text == NULL) {
    return NULL;
  }

  scan_state = extract_scan_state_json_string(json_text);
  free(json_text);
  return scan_state;
}

static bool overwrite_file_pass(HANDLE file_handle, ULONGLONG file_size_bytes,
                                BYTE fill_byte) {
  BYTE write_buffer[WRITE_BUFFER_SIZE];
  LARGE_INTEGER zero_offset;
  ULONGLONG remaining_bytes = file_size_bytes;

  memset(write_buffer, fill_byte, sizeof(write_buffer));

  zero_offset.QuadPart = 0;
  if (!SetFilePointerEx(file_handle, zero_offset, NULL, FILE_BEGIN)) {
    return false;
  }

  while (remaining_bytes > 0U) {
    DWORD bytes_to_write = (remaining_bytes > (ULONGLONG)sizeof(write_buffer))
                               ? (DWORD)sizeof(write_buffer)
                               : (DWORD)remaining_bytes;
    DWORD bytes_written = 0U;

    if (!WriteFile(file_handle, write_buffer, bytes_to_write, &bytes_written,
                   NULL)) {
      return false;
    }
    if (bytes_written != bytes_to_write) {
      SetLastError(ERROR_WRITE_FAULT);
      return false;
    }

    remaining_bytes -= bytes_written;
  }

  return FlushFileBuffers(file_handle) != 0;
}

int spig_quarantine_init(const wchar_t *quarantine_path) {
  wchar_t *root_directory = NULL;
  wchar_t *metadata_directory = NULL;
  DWORD error_code = ERROR_SUCCESS;

  if (quarantine_path == NULL || quarantine_path[0] == L'\0') {
    return ERROR_INVALID_PARAMETER;
  }

  root_directory = get_parent_directory(quarantine_path);
  if (root_directory == NULL) {
    return ERROR_INVALID_PARAMETER;
  }

  metadata_directory =
      build_metadata_directory_from_quarantine_dir(quarantine_path);
  if (metadata_directory == NULL) {
    error_code = ERROR_OUTOFMEMORY;
    goto cleanup;
  }

  if (!ensure_directory_exists(root_directory, &error_code)) {
    goto cleanup;
  }
  if (!ensure_directory_exists(quarantine_path, &error_code)) {
    goto cleanup;
  }
  if (!ensure_directory_exists(metadata_directory, &error_code)) {
    goto cleanup;
  }

  if (!set_hidden_system_attributes(root_directory, &error_code)) {
    goto cleanup;
  }
  if (!set_hidden_system_attributes(quarantine_path, &error_code)) {
    goto cleanup;
  }

  /* Security-critical: place a protected three-ACE DACL on the SPIG root so no
     permissive inherited ACEs or CREATOR OWNER entry can flow down into the
     quarantine subtree. */
  if (!apply_restrictive_dacl_only(root_directory, &error_code)) {
    goto cleanup;
  }

  /* Security-critical: place the exact quarantine DACL plus a System integrity
     label on the quarantine directory so both DAC checks and mandatory
     integrity control protect the store. */
  if (!apply_restrictive_security(quarantine_path, &error_code)) {
    goto cleanup;
  }

  /* Security-critical: on restart, re-apply the quarantine DACL and System
     label to every existing file so previously quarantined content still
     enforces the same protections after crashes or upgrades. */
  if (!harden_existing_quarantine_files(quarantine_path, &error_code)) {
    goto cleanup;
  }

  error_code = ERROR_SUCCESS;

cleanup:
  free(root_directory);
  free(metadata_directory);
  return (error_code == ERROR_SUCCESS) ? 0 : (int)error_code;
}

/* ======================= release / delete hardening ======================= */
#define SPIG_QUARANTINE_ROOT L"C:\\ProgramData\\SPIG\\quarantine"
#define SPIG_RELEASE_ROOT L"C:\\ProgramData\\SPIG\\release"

static int operation_fail(const char *operation, const wchar_t *uuid,
                          const wchar_t *path, const char *reason_code,
                          const char *detail, DWORD error_code) {
  (void)emit_operation_failed(operation, (uuid != NULL) ? uuid : L"",
                              (path != NULL) ? path : L"", reason_code, detail,
                              error_code);
  return 1;
}

static bool is_safe_uuid(const wchar_t *uuid) {
  size_t i = 0U;
  size_t n = 0U;
  if (uuid == NULL) {
    return false;
  }
  n = wcslen(uuid);
  if (n < 8U || n > 64U) {
    return false;
  }
  for (i = 0U; i < n; ++i) {
    wchar_t c = uuid[i];
    if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') ||
          (c >= L'A' && c <= L'F') || c == L'-')) {
      return false;
    }
  }
  return true;
}

/* The quarantine file must sit directly in the quarantine root and be named
   after its uuid. This stops quarantine.exe from being used to move or delete
   arbitrary files. */
static bool quarantine_path_is_in_root(const wchar_t *quarantine_path,
                                       const wchar_t *uuid) {
  wchar_t full[1024];
  size_t root_len = wcslen(SPIG_QUARANTINE_ROOT);
  const wchar_t *leaf = NULL;
  DWORD n = 0U;

  if (quarantine_path == NULL) {
    return false;
  }
  n = GetFullPathNameW(quarantine_path, (DWORD)ARRAYSIZE(full), full, NULL);
  if (n == 0U || n >= (DWORD)ARRAYSIZE(full)) {
    return false;
  }
  if (_wcsnicmp(full, SPIG_QUARANTINE_ROOT, root_len) != 0 ||
      full[root_len] != L'\\') {
    return false;
  }
  leaf = full + root_len + 1U;
  if (wcschr(leaf, L'\\') != NULL || wcschr(leaf, L'/') != NULL ||
      wcschr(leaf, L':') != NULL) {
    return false;
  }
  return _wcsnicmp(leaf, uuid, wcslen(uuid)) == 0;
}

/* Read the trusted SHA-256 the watcher stored in the metadata record for this
 * uuid. */
static bool read_expected_sha256(const wchar_t *quarantine_path,
                                 const wchar_t *uuid, char out[65]) {
  wchar_t *metadata_dir =
      build_metadata_directory_from_quarantine_file(quarantine_path);
  wchar_t *metadata_path = NULL;
  char *json = NULL;
  const char *p = NULL;
  size_t i = 0U;
  bool ok = false;

  if (metadata_dir == NULL) {
    return false;
  }
  metadata_path = build_metadata_file_path(metadata_dir, uuid);
  free(metadata_dir);
  if (metadata_path == NULL) {
    return false;
  }
  json = read_entire_file_utf8(metadata_path);
  free(metadata_path);
  if (json == NULL) {
    return false;
  }
  p = strstr(json, "\"sha256_hex\"");
  if (p != NULL) {
    p += strlen("\"sha256_hex\"");
    while (*p == ' ' || *p == '\t') {
      ++p;
    }
    if (*p == ':') {
      ++p;
      while (*p == ' ' || *p == '\t') {
        ++p;
      }
      if (*p == '"') {
        ++p;
        for (i = 0U; i < 64U; ++i) {
          char c = p[i];
          if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                (c >= 'A' && c <= 'F'))) {
            break;
          }
          out[i] = c;
        }
        if (i == 64U && p[64] == '"') {
          out[64] = '\0';
          ok = true;
        }
      }
    }
  }
  free(json);
  return ok;
}

/* SHA-256 of the whole file, read from an already-open handle. */
static bool sha256_of_handle(HANDLE file_handle, char out[65]) {
  static const char hex[] = "0123456789abcdef";
  BCRYPT_ALG_HANDLE algorithm = NULL;
  BCRYPT_HASH_HANDLE hash = NULL;
  unsigned char digest[32];
  unsigned char *buffer = NULL;
  LARGE_INTEGER start;
  DWORD got = 0U;
  size_t i = 0U;
  bool ok = false;

  start.QuadPart = 0;
  if (!SetFilePointerEx(file_handle, start, NULL, FILE_BEGIN)) {
    return false;
  }
  buffer = (unsigned char *)malloc(WRITE_BUFFER_SIZE);
  if (buffer == NULL) {
    return false;
  }
  if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(
          &algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0))) {
    free(buffer);
    return false;
  }
  if (!BCRYPT_SUCCESS(
          BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0))) {
    goto done;
  }
  for (;;) {
    if (!ReadFile(file_handle, buffer, WRITE_BUFFER_SIZE, &got, NULL)) {
      goto done;
    }
    if (got == 0U) {
      break;
    }
    if (!BCRYPT_SUCCESS(BCryptHashData(hash, buffer, got, 0))) {
      goto done;
    }
  }
  if (!BCRYPT_SUCCESS(
          BCryptFinishHash(hash, digest, (ULONG)sizeof(digest), 0))) {
    goto done;
  }
  for (i = 0U; i < sizeof(digest); ++i) {
    out[i * 2U] = hex[digest[i] >> 4];
    out[i * 2U + 1U] = hex[digest[i] & 0x0FU];
  }
  out[64] = '\0';
  ok = true;
done:
  if (hash != NULL) {
    BCryptDestroyHash(hash);
  }
  if (algorithm != NULL) {
    BCryptCloseAlgorithmProvider(algorithm, 0);
  }
  free(buffer);
  return ok;
}

static bool split_destination(const wchar_t *destination_path, wchar_t *dir_out,
                              size_t dir_cap, wchar_t *leaf_out,
                              size_t leaf_cap) {
  const wchar_t *last_sep = NULL;
  const wchar_t *p = NULL;
  size_t dir_len = 0U;
  size_t leaf_len = 0U;

  if (destination_path == NULL) {
    return false;
  }
  for (p = destination_path; *p != L'\0'; ++p) {
    if (*p == L'\\' || *p == L'/') {
      last_sep = p;
    }
  }
  if (last_sep == NULL || last_sep == destination_path) {
    return false;
  }
  dir_len = (size_t)(last_sep - destination_path);
  leaf_len = wcslen(last_sep + 1);
  if (leaf_len == 0U || dir_len + 1U > dir_cap || leaf_len + 1U > leaf_cap) {
    return false;
  }
  memcpy(dir_out, destination_path, dir_len * sizeof(wchar_t));
  dir_out[dir_len] = L'\0';
  memcpy(leaf_out, last_sep + 1, (leaf_len + 1U) * sizeof(wchar_t));
  return true;
}

/* Reject (never rewrite) anything that is not a plain Windows file name. */
static bool leaf_is_safe(const wchar_t *leaf) {
  static const wchar_t *const reserved[] = {
      L"CON",  L"PRN",  L"AUX",  L"NUL",  L"COM1", L"COM2", L"COM3", L"COM4",
      L"COM5", L"COM6", L"COM7", L"COM8", L"COM9", L"LPT1", L"LPT2", L"LPT3",
      L"LPT4", L"LPT5", L"LPT6", L"LPT7", L"LPT8", L"LPT9"};
  wchar_t stem[16];
  size_t n = wcslen(leaf);
  size_t i = 0U;
  size_t stem_len = 0U;

  if (n == 0U || n > 200U) {
    return false;
  }
  for (i = 0U; i < n; ++i) {
    wchar_t c = leaf[i];
    if (c < 32 || wcschr(L"\\/:*?\"<>|", c) != NULL) {
      return false;
    }
  }
  if (leaf[n - 1U] == L'.' || leaf[n - 1U] == L' ') {
    return false;
  }
  while (leaf[stem_len] != L'\0' && leaf[stem_len] != L'.' && stem_len < 15U) {
    stem[stem_len] = leaf[stem_len];
    ++stem_len;
  }
  if (leaf[stem_len] != L'\0' && leaf[stem_len] != L'.') {
    return true; /* stem longer than any reserved device name */
  }
  stem[stem_len] = L'\0';
  while (stem_len > 0U && stem[stem_len - 1U] == L' ') {
    stem[--stem_len] = L'\0';
  }
  for (i = 0U; i < ARRAYSIZE(reserved); ++i) {
    if (_wcsicmp(stem, reserved[i]) == 0) {
      return false;
    }
  }
  return true;
}

static bool build_destination_candidate(const wchar_t *dir, const wchar_t *leaf,
                                        unsigned attempt, wchar_t *out,
                                        size_t cap) {
  const wchar_t *dot = wcsrchr(leaf, L'.');
  size_t stem_len =
      (dot != NULL && dot != leaf) ? (size_t)(dot - leaf) : wcslen(leaf);
  const wchar_t *extension = (dot != NULL && dot != leaf) ? dot : L"";

  if (attempt == 0U) {
    return SUCCEEDED(StringCchPrintfW(out, cap, L"%ls\\%ls", dir, leaf));
  }
  return SUCCEEDED(StringCchPrintfW(out, cap, L"%ls\\%.*ls (%u)%ls", dir,
                                    (int)stem_len, leaf, attempt, extension));
}

/* Rename the file that THIS HANDLE refers to (handle opened with DELETE
 * access); never overwrites. */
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

int spig_quarantine_release(const wchar_t *quarantine_path,
                            const wchar_t *destination_path,
                            const wchar_t *uuid) {
  DWORD error_code = ERROR_SUCCESS;
  char reason_detail[512];
  char expected_sha[65];
  char actual_sha[65];
  wchar_t dest_dir[1024];
  wchar_t leaf[260];
  wchar_t final_path[1400];
  HANDLE handle = INVALID_HANDLE_VALUE;
  BY_HANDLE_FILE_INFORMATION info;
  unsigned attempt = 0U;
  bool renamed = false;
  bool all_zero = true;
  size_t i = 0U;

  reason_detail[0] = '\0';
  expected_sha[0] = '\0';
  actual_sha[0] = '\0';

  /* 1. Only real quarantine entries: valid uuid, file directly inside the
   * quarantine root. */
  if (!is_safe_uuid(uuid) ||
      !quarantine_path_is_in_root(quarantine_path, uuid)) {
    return operation_fail(
        "RELEASE", uuid, quarantine_path, "INTERNAL_ERROR",
        "Rejected: uuid or path is not a valid quarantine entry",
        ERROR_INVALID_PARAMETER);
  }
  /* 2. The trusted hash recorded by the watcher. An all-zero hash marks an
   * oversized, unhashed file. */
  if (!read_expected_sha256(quarantine_path, uuid, expected_sha)) {
    return operation_fail("RELEASE", uuid, quarantine_path, "INTERNAL_ERROR",
                          "No trusted hash record for this quarantine entry",
                          ERROR_INVALID_DATA);
  }
  for (i = 0U; i < 64U; ++i) {
    if (expected_sha[i] != '0') {
      all_zero = false;
      break;
    }
  }
  if (all_zero) {
    return operation_fail("RELEASE", uuid, quarantine_path, "INTERNAL_ERROR",
                          "File was too large to hash; release refused",
                          ERROR_INVALID_DATA);
  }
  /* 3. Destination must be a plain file name in a directory; never rewrite
   * names, reject them. */
  if (!split_destination(destination_path, dest_dir, ARRAYSIZE(dest_dir), leaf,
                         ARRAYSIZE(leaf)) ||
      !leaf_is_safe(leaf)) {
    return operation_fail(
        "RELEASE", uuid, quarantine_path, "INTERNAL_ERROR",
        "Rejected: destination is not a plain, safe file path",
        ERROR_INVALID_NAME);
  }
  /* 3b. Invariant I1: a verified file may only go to the clean (release)
   * folder. It must never go back into the watched folder (the watcher would
   * quarantine it again in a loop) or anywhere else. */
  {
    wchar_t full_dir[1024];
    DWORD full_len = GetFullPathNameW(dest_dir, (DWORD)ARRAYSIZE(full_dir),
                                      full_dir, NULL);
    while (full_len > 0U && full_dir[full_len - 1U] == L'\\') {
      full_dir[--full_len] = L'\0';
    }
    if (full_len == 0U || full_len >= (DWORD)ARRAYSIZE(full_dir) ||
        _wcsicmp(full_dir, SPIG_RELEASE_ROOT) != 0) {
      return operation_fail(
          "RELEASE", uuid, quarantine_path, "INTERNAL_ERROR",
          "Rejected: destination must be the SPIG release folder",
          ERROR_INVALID_PARAMETER);
    }
    if (!CreateDirectoryW(SPIG_RELEASE_ROOT, NULL) &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
      error_code = GetLastError();
      set_reason_detail_win32(reason_detail, ARRAYSIZE(reason_detail),
                              "Cannot create the release folder", error_code);
      return operation_fail("RELEASE", uuid, quarantine_path, "MOVE_FAILED",
                            reason_detail, error_code);
    }
  }
  /* 4. Open once, deny other writers and deleters, never follow links. Hash AND
   * rename on this handle. */
  handle =
      CreateFileW(quarantine_path, GENERIC_READ | DELETE, FILE_SHARE_READ, NULL,
                  OPEN_EXISTING,
                  FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (handle == INVALID_HANDLE_VALUE) {
    error_code = GetLastError();
    set_reason_detail_win32(reason_detail, ARRAYSIZE(reason_detail),
                            "Failed to open quarantine file for release",
                            error_code);
    return operation_fail("RELEASE", uuid, quarantine_path,
                          (error_code == ERROR_FILE_NOT_FOUND ||
                           error_code == ERROR_PATH_NOT_FOUND)
                              ? "FILE_NOT_FOUND"
                              : "INTERNAL_ERROR",
                          reason_detail, error_code);
  }
  if (!GetFileInformationByHandle(handle, &info) ||
      (info.dwFileAttributes &
       (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0U) {
    error_code = GetLastError();
    CloseHandle(handle);
    return operation_fail(
        "RELEASE", uuid, quarantine_path, "INTERNAL_ERROR",
        "Quarantine entry is a link or directory; release refused", error_code);
  }
  /* 5. Invariant I2: the bytes we release must hash to the value recorded when
   * they were quarantined. */
  if (!sha256_of_handle(handle, actual_sha)) {
    error_code = GetLastError();
    CloseHandle(handle);
    return operation_fail("RELEASE", uuid, quarantine_path, "INTERNAL_ERROR",
                          "Failed to hash quarantine file before release",
                          error_code);
  }
  if (_stricmp(actual_sha, expected_sha) != 0) {
    CloseHandle(handle);
    return operation_fail("RELEASE", uuid, quarantine_path, "HASH_MISMATCH",
                          "SHA-256 of the quarantined file does not match the "
                          "recorded hash; release refused",
                          ERROR_CRC);
  }
  /* 6. Rename through the handle. Never overwrite: if the name exists, try
   * "name (1).ext", ... */
  for (attempt = 0U; attempt < 100U; ++attempt) {
    if (!build_destination_candidate(dest_dir, leaf, attempt, final_path,
                                     ARRAYSIZE(final_path))) {
      error_code = ERROR_FILENAME_EXCED_RANGE;
      break;
    }
    if (rename_handle_to_path(handle, final_path, &error_code)) {
      renamed = true;
      break;
    }
    if (error_code != ERROR_ALREADY_EXISTS && error_code != ERROR_FILE_EXISTS) {
      break;
    }
  }
  CloseHandle(handle);
  if (!renamed) {
    set_reason_detail_win32(reason_detail, ARRAYSIZE(reason_detail),
                            "Rename through handle failed during release",
                            error_code);
    return operation_fail("RELEASE", uuid, quarantine_path, "MOVE_FAILED",
                          reason_detail, error_code);
  }
  /* The quarantine DACL travelled with the file. Reset it so the released file
     inherits the destination directory's ACLs. A failure here is reported but
     does not undo the release. */
  error_code = SetNamedSecurityInfoW(final_path, SE_FILE_OBJECT,
                                     DACL_SECURITY_INFORMATION |
                                         UNPROTECTED_DACL_SECURITY_INFORMATION,
                                     NULL, NULL, NULL, NULL);
  if (error_code != ERROR_SUCCESS) {
    fwprintf(stderr,
             L"Warning: released file at %ls retains quarantine DACL (Win32 "
             L"error %lu); "
             L"manual ACL reset required.\n",
             final_path, (unsigned long)error_code);
    fflush(stderr);
  }
  if (!emit_operation_success("RELEASE", uuid, quarantine_path)) {
    return 1;
  }
  return 0;
}

int spig_quarantine_delete(const wchar_t *quarantine_path,
                           const wchar_t *uuid) {
  if (!is_safe_uuid(uuid) ||
      !quarantine_path_is_in_root(quarantine_path, uuid)) {
    return operation_fail(
        "DELETE", uuid, quarantine_path, "INTERNAL_ERROR",
        "Rejected: uuid or path is not a valid quarantine entry",
        ERROR_INVALID_PARAMETER);
  }
  HANDLE file_handle = INVALID_HANDLE_VALUE;
  LARGE_INTEGER file_size;
  DWORD error_code = ERROR_SUCCESS;
  char reason_detail[512];
  wchar_t *metadata_directory = NULL;
  wchar_t *metadata_path = NULL;

  reason_detail[0] = '\0';
  file_size.QuadPart = 0;

  file_handle = CreateFileW(quarantine_path, GENERIC_WRITE, 0U, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (file_handle == INVALID_HANDLE_VALUE) {
    error_code = GetLastError();
    if (error_code == ERROR_FILE_NOT_FOUND ||
        error_code == ERROR_PATH_NOT_FOUND) {
      set_reason_detail_win32(reason_detail, ARRAYSIZE(reason_detail),
                              "Quarantine file not found", error_code);
      (void)emit_operation_failed("DELETE", uuid, quarantine_path,
                                  "FILE_NOT_FOUND", reason_detail, error_code);
      return 1;
    }

    if (error_code == ERROR_ACCESS_DENIED ||
        error_code == ERROR_SHARING_VIOLATION) {
      set_reason_detail_win32(
          reason_detail, ARRAYSIZE(reason_detail),
          "Failed to open quarantine file for secure delete", error_code);
      (void)emit_operation_failed("DELETE", uuid, quarantine_path,
                                  "ACCESS_DENIED", reason_detail, error_code);
      return 1;
    }

    set_reason_detail_win32(reason_detail, ARRAYSIZE(reason_detail),
                            "Failed to open quarantine file for secure delete",
                            error_code);
    (void)emit_operation_failed("DELETE", uuid, quarantine_path,
                                "INTERNAL_ERROR", reason_detail, error_code);
    return 1;
  }

  if (!GetFileSizeEx(file_handle, &file_size) || file_size.QuadPart < 0) {
    error_code = GetLastError();
    set_reason_detail_win32(reason_detail, ARRAYSIZE(reason_detail),
                            "GetFileSizeEx failed during wipe", error_code);
    (void)emit_operation_failed("DELETE", uuid, quarantine_path, "WIPE_FAILED",
                                reason_detail, error_code);
    goto cleanup;
  }

  /* Best-effort prototype hygiene only: repeated overwrites reduce obvious
     forensic recovery on simple media, but SSD wear leveling means this does
     not guarantee physical erasure in production. */
  if (file_size.QuadPart > 0) {
    if (!overwrite_file_pass(file_handle, (ULONGLONG)file_size.QuadPart,
                             0x00U)) {
      error_code = GetLastError();
      set_reason_detail_win32(reason_detail, ARRAYSIZE(reason_detail),
                              "First overwrite pass failed", error_code);
      (void)emit_operation_failed("DELETE", uuid, quarantine_path,
                                  "WIPE_FAILED", reason_detail, error_code);
      goto cleanup;
    }
    if (!overwrite_file_pass(file_handle, (ULONGLONG)file_size.QuadPart,
                             0xFFU)) {
      error_code = GetLastError();
      set_reason_detail_win32(reason_detail, ARRAYSIZE(reason_detail),
                              "Second overwrite pass failed", error_code);
      (void)emit_operation_failed("DELETE", uuid, quarantine_path,
                                  "WIPE_FAILED", reason_detail, error_code);
      goto cleanup;
    }
    if (!overwrite_file_pass(file_handle, (ULONGLONG)file_size.QuadPart,
                             0x00U)) {
      error_code = GetLastError();
      set_reason_detail_win32(reason_detail, ARRAYSIZE(reason_detail),
                              "Third overwrite pass failed", error_code);
      (void)emit_operation_failed("DELETE", uuid, quarantine_path,
                                  "WIPE_FAILED", reason_detail, error_code);
      goto cleanup;
    }
  }

  if (!CloseHandle(file_handle)) {
    file_handle = INVALID_HANDLE_VALUE;
    error_code = GetLastError();
    set_reason_detail_win32(reason_detail, ARRAYSIZE(reason_detail),
                            "CloseHandle failed after wipe", error_code);
    (void)emit_operation_failed("DELETE", uuid, quarantine_path, "WIPE_FAILED",
                                reason_detail, error_code);
    return 1;
  }
  file_handle = INVALID_HANDLE_VALUE;

  if (!DeleteFileW(quarantine_path)) {
    error_code = GetLastError();
    set_reason_detail_win32(reason_detail, ARRAYSIZE(reason_detail),
                            "DeleteFileW failed after wipe", error_code);
    (void)emit_operation_failed("DELETE", uuid, quarantine_path,
                                "DELETE_FAILED", reason_detail, error_code);
    return 1;
  }

  metadata_directory =
      build_metadata_directory_from_quarantine_file(quarantine_path);
  if (metadata_directory != NULL) {
    metadata_path = build_metadata_file_path(metadata_directory, uuid);
  }

  if (metadata_path != NULL && !DeleteFileW(metadata_path)) {
    DWORD metadata_error = GetLastError();
    fwprintf(stderr,
             L"Warning: failed to delete metadata file %ls (error %lu).\n",
             metadata_path, (unsigned long)metadata_error);
    fflush(stderr);
  }

  if (!emit_operation_success("DELETE", uuid, quarantine_path)) {
    free(metadata_directory);
    free(metadata_path);
    return 1;
  }

  free(metadata_directory);
  free(metadata_path);
  return 0;

cleanup:
  if (file_handle != INVALID_HANDLE_VALUE) {
    CloseHandle(file_handle);
  }
  free(metadata_directory);
  free(metadata_path);
  return 1;
}

int spig_quarantine_list(const wchar_t *quarantine_dir) {
  WIN32_FIND_DATAW find_data;
  HANDLE find_handle = INVALID_HANDLE_VALUE;
  wchar_t *search_pattern = NULL;
  wchar_t *metadata_directory = NULL;
  string_builder_t builder;
  bool first_entry = true;
  bool success = false;

  if (!sb_init(&builder)) {
    return 1;
  }

  if (!sb_append_char(&builder, '[')) {
    sb_free(&builder);
    return 1;
  }

  search_pattern = join_path(quarantine_dir, L"*");
  metadata_directory =
      build_metadata_directory_from_quarantine_dir(quarantine_dir);
  if (search_pattern == NULL || metadata_directory == NULL) {
    goto cleanup;
  }

  find_handle = FindFirstFileW(search_pattern, &find_data);
  if (find_handle == INVALID_HANDLE_VALUE) {
    DWORD error_code = GetLastError();
    if (error_code == ERROR_FILE_NOT_FOUND) {
      success = sb_append_char(&builder, ']') && emit_json_line(builder.data);
    }
    goto cleanup;
  }

  do {
    wchar_t *uuid = NULL;
    wchar_t *metadata_path = NULL;
    char *scan_state = NULL;
    char timestamp_utc[TIMESTAMP_UTC_LENGTH];
    ULONGLONG file_size_bytes =
        ((ULONGLONG)find_data.nFileSizeHigh << 32) | find_data.nFileSizeLow;

    if (wcscmp(find_data.cFileName, L".") == 0 ||
        wcscmp(find_data.cFileName, L"..") == 0) {
      continue;
    }
    if ((find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
      continue;
    }

    uuid = filename_without_extension_alloc(find_data.cFileName);
    if (uuid == NULL) {
      goto cleanup;
    }

    metadata_path = build_metadata_file_path(metadata_directory, uuid);
    if (metadata_path != NULL) {
      scan_state = read_scan_state_from_metadata(metadata_path);
    }
    if (scan_state == NULL) {
      scan_state = _strdup("UNKNOWN");
      if (scan_state == NULL) {
        free(uuid);
        free(metadata_path);
        goto cleanup;
      }
    }

    if (!filetime_to_iso8601_utc(&find_data.ftCreationTime, timestamp_utc)) {
      free(uuid);
      free(metadata_path);
      free(scan_state);
      goto cleanup;
    }

    if (!first_entry && !sb_append_char(&builder, ',')) {
      free(uuid);
      free(metadata_path);
      free(scan_state);
      goto cleanup;
    }
    first_entry = false;

    if (!(sb_append_char(&builder, '{') &&
          sb_append_json_string_ascii(&builder, "uuid") &&
          sb_append_char(&builder, ':') &&
          sb_append_json_string_wide(&builder, uuid) &&
          sb_append_char(&builder, ',') &&
          sb_append_json_string_ascii(&builder, "filename") &&
          sb_append_char(&builder, ':') &&
          sb_append_json_string_wide(&builder, find_data.cFileName) &&
          sb_append_char(&builder, ',') &&
          sb_append_json_string_ascii(&builder, "file_size_bytes") &&
          sb_append_char(&builder, ':') &&
          sb_append_u64(&builder, file_size_bytes) &&
          sb_append_char(&builder, ',') &&
          sb_append_json_string_ascii(&builder, "creation_timestamp_utc") &&
          sb_append_char(&builder, ':') &&
          sb_append_json_string_ascii(&builder, timestamp_utc) &&
          sb_append_char(&builder, ',') &&
          sb_append_json_string_ascii(&builder, "scan_state") &&
          sb_append_char(&builder, ':') &&
          sb_append_json_string_ascii(&builder, scan_state) &&
          sb_append_char(&builder, '}'))) {
      free(uuid);
      free(metadata_path);
      free(scan_state);
      goto cleanup;
    }

    free(uuid);
    free(metadata_path);
    free(scan_state);
  } while (FindNextFileW(find_handle, &find_data) != 0);

  if (GetLastError() != ERROR_NO_MORE_FILES) {
    goto cleanup;
  }

  success = sb_append_char(&builder, ']') && emit_json_line(builder.data);

cleanup:
  if (find_handle != INVALID_HANDLE_VALUE) {
    FindClose(find_handle);
  }
  free(search_pattern);
  free(metadata_directory);
  sb_free(&builder);
  return success ? 0 : 1;
}

static void print_usage(void) {
  fwprintf(stderr, L"Usage:\n"
                   L"  quarantine.exe --init <quarantine_path>\n"
                   L"  quarantine.exe --release <quarantine_path> "
                   L"<destination_path> <uuid>\n"
                   L"  quarantine.exe --delete <quarantine_path> <uuid>\n"
                   L"  quarantine.exe --list <quarantine_dir>\n");
}

int wmain(int argc, wchar_t **argv) {
  int result = 0;

  (void)_setmode(_fileno(stdout), _O_BINARY);
  (void)_setmode(_fileno(stderr), _O_BINARY);

  if (argc < 3) {
    print_usage();
    return 2;
  }

  if (wcscmp(argv[1], L"--init") == 0) {
    if (argc != 3) {
      print_usage();
      return 2;
    }

    result = spig_quarantine_init(argv[2]);
    if (result == 0) {
      fwprintf(stderr, L"spig_quarantine_init succeeded.\n");
    } else {
      fwprintf(stderr, L"spig_quarantine_init failed with error %d.\n", result);
    }
    fflush(stderr);
    return result;
  }

  if (wcscmp(argv[1], L"--release") == 0) {
    if (argc != 5) {
      print_usage();
      return 2;
    }
    return spig_quarantine_release(argv[2], argv[3], argv[4]);
  }

  if (wcscmp(argv[1], L"--delete") == 0) {
    if (argc != 4) {
      print_usage();
      return 2;
    }
    return spig_quarantine_delete(argv[2], argv[3]);
  }

  if (wcscmp(argv[1], L"--list") == 0) {
    if (argc != 3) {
      print_usage();
      return 2;
    }
    return spig_quarantine_list(argv[2]);
  }

  print_usage();
  return 2;
}

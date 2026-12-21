# Subsystem: include (page 2 of 2)
Previous: [KB_include.md](KB_include.md)

## include/c2_rest_api.h
- Layer: presentation
- Language: h
- Symbols:
  - `c2_rest_api_process` (function, line 4) `bool c2_rest_api_process(void);`
  - `C2_REST_API_H` (macro, line 2) `#define C2_REST_API_H`
- Imported by: `mutants/src/c2_rest_api.c`, `src/c2_rest_api.c`

## include/cJSON.c
- Doc: case_insensitive_strcmp: /* This is a safeguard to prevent copy-pasters from using incompatible...
- Layer: utility
- Language: c
- Symbols:
  - `internal_hooks` (struct, line 158)
  - `error` (struct, line 89)
  - `parse_buffer` (struct, line 292)
  - `printbuffer` (struct, line 485)
  - `CJSON_PUBLIC` (function, line 96) `CJSON_PUBLIC(const char *) cJSON_GetErrorPtr(void)`
  - `CJSON_PUBLIC` (function, line 101) `CJSON_PUBLIC(char *) cJSON_GetStringValue(const cJSON *const item)`
  - `CJSON_PUBLIC` (function, line 111) `CJSON_PUBLIC(double) cJSON_GetNumberValue(const cJSON *const item)`
  - `CJSON_PUBLIC` (function, line 126) `CJSON_PUBLIC(const char *) cJSON_Version(void)`
  - `case_insensitive_strcmp` (function, line 135) `static int case_insensitive_strcmp(const unsigned char *string1, const unsigned char *string2)`
  - `internal_malloc` (function, line 167) `static void *CJSON_CDECL internal_malloc(size_t size)`
  - `internal_free` (function, line 171) `static void CJSON_CDECL internal_free(void *pointer)`
  - `internal_realloc` (function, line 175) `static void *CJSON_CDECL internal_realloc(void *pointer, size_t size)`
  - `cJSON_strdup` (function, line 190) `static unsigned char *cJSON_strdup(const unsigned char *string, const internal_hooks *const hooks)`
  - `CJSON_PUBLIC` (function, line 211) `CJSON_PUBLIC(void) cJSON_InitHooks(cJSON_Hooks *hooks)`
  - `cJSON_New_Item` (function, line 243) `static cJSON *cJSON_New_Item(const internal_hooks *const hooks)`
  - `get_decimal_point` (function, line 282) `static unsigned char get_decimal_point(void)`
  - `parse_number` (function, line 311) `static cJSON_bool parse_number(cJSON *const item, parse_buffer *const input_buffer)`
  - `ensure` (function, line 497) `static unsigned char *ensure(printbuffer *const p, size_t needed)`
  - `update_offset` (function, line 583) `static void update_offset(printbuffer *const buffer)`
  - `compare_double` (function, line 596) `static cJSON_bool compare_double(double a, double b)`
  - `print_number` (function, line 603) `static cJSON_bool print_number(const cJSON *const item, printbuffer *const output_buffer)`
  - `parse_hex4` (function, line 673) `static unsigned parse_hex4(const unsigned char *const input)`
  - `utf16_literal_to_utf8` (function, line 710) `static unsigned char utf16_literal_to_utf8(const unsigned char *const input_pointer,
            ...`
  - `parse_string` (function, line 832) `static cJSON_bool parse_string(cJSON *const item, parse_buffer *const input_buffer)`
  - `print_string_ptr` (function, line 964) `static cJSON_bool print_string_ptr(const unsigned char *const input,
                            ...`
  - `print_string` (function, line 1087) `static cJSON_bool print_string(const cJSON *const item, printbuffer *const p)`
  - `buffer_skip_whitespace` (function, line 1101) `static parse_buffer *buffer_skip_whitespace(parse_buffer *const buffer)`
  - `skip_utf8_bom` (function, line 1127) `static parse_buffer *skip_utf8_bom(parse_buffer *const buffer)`
  - `CJSON_PUBLIC` (function, line 1143) `CJSON_PUBLIC(cJSON *)
cJSON_ParseWithOpts(const char *value, const char **return_parse_end,
     ...`
  - `CJSON_PUBLIC` (function, line 1251) `CJSON_PUBLIC(cJSON *) cJSON_ParseWithLength(const char *value, size_t buffer_length)`
  - `print` (function, line 1258) `static unsigned char *print(const cJSON *const item, cJSON_bool format,
                         ...`
  - `CJSON_PUBLIC` (function, line 1333) `CJSON_PUBLIC(char *) cJSON_PrintUnformatted(const cJSON *item)`
  - `CJSON_PUBLIC` (function, line 1338) `CJSON_PUBLIC(char *) cJSON_PrintBuffered(const cJSON *item, int prebuffer, cJSON_bool fmt)`
  - `CJSON_PUBLIC` (function, line 1369) `CJSON_PUBLIC(cJSON_bool)
cJSON_PrintPreallocated(cJSON *item, char *buffer, const int length, con...`
  - `parse_value` (function, line 1390) `static cJSON_bool parse_value(cJSON *const item, parse_buffer *const input_buffer)`
  - `print_value` (function, line 1450) `static cJSON_bool print_value(const cJSON *const item, printbuffer *const output_buffer)`
  - `parse_array` (function, line 1524) `static cJSON_bool parse_array(cJSON *const item, parse_buffer *const input_buffer)`
  - `print_array` (function, line 1621) `static cJSON_bool print_array(const cJSON *const item, printbuffer *const output_buffer)`
  - `parse_object` (function, line 1683) `static cJSON_bool parse_object(cJSON *const item, parse_buffer *const input_buffer)`
  - `print_object` (function, line 1801) `static cJSON_bool print_object(const cJSON *const item, printbuffer *const output_buffer)`
  - `get_array_item` (function, line 1937) `static cJSON *get_array_item(const cJSON *array, size_t index)`
  - `CJSON_PUBLIC` (function, line 1956) `CJSON_PUBLIC(cJSON *) cJSON_GetArrayItem(const cJSON *array, int index)`
  - `get_object_item` (function, line 1966) `static cJSON *get_object_item(const cJSON *const object, const char *const name,
                ...`
  - `CJSON_PUBLIC` (function, line 2003) `CJSON_PUBLIC(cJSON *) cJSON_GetObjectItem(const cJSON *const object, const char *const string)`
  - `CJSON_PUBLIC` (function, line 2008) `CJSON_PUBLIC(cJSON *)
cJSON_GetObjectItemCaseSensitive(const cJSON *const object, const char *con...`
  - `CJSON_PUBLIC` (function, line 2014) `CJSON_PUBLIC(cJSON_bool) cJSON_HasObjectItem(const cJSON *object, const char *string)`
  - `suffix_object` (function, line 2020) `static void suffix_object(cJSON *prev, cJSON *item)`
  - `create_reference` (function, line 2027) `static cJSON *create_reference(const cJSON *item, const internal_hooks *const hooks)`
  - `add_item_to_array` (function, line 2048) `static cJSON_bool add_item_to_array(cJSON *array, cJSON *item)`
  - `cast_away_const` (function, line 2095) `static void *cast_away_const(const void *string)`
  - `add_item_to_object` (function, line 2104) `static cJSON_bool add_item_to_object(cJSON *const object, const char *const string,
             ...`
  - `CJSON_PUBLIC` (function, line 2143) `CJSON_PUBLIC(cJSON_bool) cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item)`
  - `CJSON_PUBLIC` (function, line 2154) `CJSON_PUBLIC(cJSON_bool) cJSON_AddItemReferenceToArray(cJSON *array, cJSON *item)`
  - `CJSON_PUBLIC` (function, line 2164) `CJSON_PUBLIC(cJSON_bool)
cJSON_AddItemReferenceToObject(cJSON *object, const char *string, cJSON ...`
  - `CJSON_PUBLIC` (function, line 2176) `CJSON_PUBLIC(cJSON *) cJSON_AddNullToObject(cJSON *const object, const char *const name)`
  - `CJSON_PUBLIC` (function, line 2188) `CJSON_PUBLIC(cJSON *) cJSON_AddTrueToObject(cJSON *const object, const char *const name)`
  - `CJSON_PUBLIC` (function, line 2200) `CJSON_PUBLIC(cJSON *) cJSON_AddFalseToObject(cJSON *const object, const char *const name)`
  - `CJSON_PUBLIC` (function, line 2212) `CJSON_PUBLIC(cJSON *)
cJSON_AddBoolToObject(cJSON *const object, const char *const name, const cJ...`
  - `CJSON_PUBLIC` (function, line 2225) `CJSON_PUBLIC(cJSON *)
cJSON_AddNumberToObject(cJSON *const object, const char *const name, const ...`
  - `CJSON_PUBLIC` (function, line 2238) `CJSON_PUBLIC(cJSON *)
cJSON_AddStringToObject(cJSON *const object, const char *const name, const ...`
  - `CJSON_PUBLIC` (function, line 2251) `CJSON_PUBLIC(cJSON *)
cJSON_AddRawToObject(cJSON *const object, const char *const name, const cha...`
  - `CJSON_PUBLIC` (function, line 2264) `CJSON_PUBLIC(cJSON *) cJSON_AddObjectToObject(cJSON *const object, const char *const name)`
  - `CJSON_PUBLIC` (function, line 2276) `CJSON_PUBLIC(cJSON *) cJSON_AddArrayToObject(cJSON *const object, const char *const name)`
  - `CJSON_PUBLIC` (function, line 2288) `CJSON_PUBLIC(cJSON *) cJSON_DetachItemViaPointer(cJSON *parent, cJSON *const item)`
  - `CJSON_PUBLIC` (function, line 2324) `CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromArray(cJSON *array, int which)`
  - `CJSON_PUBLIC` (function, line 2334) `CJSON_PUBLIC(void) cJSON_DeleteItemFromArray(cJSON *array, int which)`
  - `CJSON_PUBLIC` (function, line 2339) `CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromObject(cJSON *object, const char *string)`
  - `CJSON_PUBLIC` (function, line 2346) `CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromObjectCaseSensitive(cJSON *object, const char *string)`
  - `CJSON_PUBLIC` (function, line 2353) `CJSON_PUBLIC(void) cJSON_DeleteItemFromObject(cJSON *object, const char *string)`
  - `CJSON_PUBLIC` (function, line 2358) `CJSON_PUBLIC(void) cJSON_DeleteItemFromObjectCaseSensitive(cJSON *object, const char *string)`
  - `CJSON_PUBLIC` (function, line 2400) `CJSON_PUBLIC(cJSON_bool)
cJSON_ReplaceItemViaPointer(cJSON *const parent, cJSON *const item, cJSO...`
  - `CJSON_PUBLIC` (function, line 2451) `CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemInArray(cJSON *array, int which, cJSON *newitem)`
  - `replace_item_in_object` (function, line 2461) `static cJSON_bool replace_item_in_object(cJSON *object, const char *string, cJSON *replacement,
 ...`
  - `CJSON_PUBLIC` (function, line 2486) `CJSON_PUBLIC(cJSON_bool)
cJSON_ReplaceItemInObject(cJSON *object, const char *string, cJSON *newi...`
  - `CJSON_PUBLIC` (function, line 2492) `CJSON_PUBLIC(cJSON_bool)
cJSON_ReplaceItemInObjectCaseSensitive(cJSON *object, const char *string...`
  - `CJSON_PUBLIC` (function, line 2510) `CJSON_PUBLIC(cJSON *) cJSON_CreateTrue(void)`
  - `CJSON_PUBLIC` (function, line 2521) `CJSON_PUBLIC(cJSON *) cJSON_CreateFalse(void)`
  - `CJSON_PUBLIC` (function, line 2532) `CJSON_PUBLIC(cJSON *) cJSON_CreateBool(cJSON_bool boolean)`
  - `CJSON_PUBLIC` (function, line 2543) `CJSON_PUBLIC(cJSON *) cJSON_CreateNumber(double num)`
  - `CJSON_PUBLIC` (function, line 2568) `CJSON_PUBLIC(cJSON *) cJSON_CreateString(const char *string)`
  - `CJSON_PUBLIC` (function, line 2585) `CJSON_PUBLIC(cJSON *) cJSON_CreateStringReference(const char *string)`
  - `CJSON_PUBLIC` (function, line 2597) `CJSON_PUBLIC(cJSON *) cJSON_CreateObjectReference(const cJSON *child)`
  - `CJSON_PUBLIC` (function, line 2609) `CJSON_PUBLIC(cJSON *) cJSON_CreateArrayReference(const cJSON *child)`
  - `CJSON_PUBLIC` (function, line 2621) `CJSON_PUBLIC(cJSON *) cJSON_CreateRaw(const char *raw)`
  - `CJSON_PUBLIC` (function, line 2638) `CJSON_PUBLIC(cJSON *) cJSON_CreateArray(void)`
  - `CJSON_PUBLIC` (function, line 2649) `CJSON_PUBLIC(cJSON *) cJSON_CreateObject(void)`
  - `CJSON_PUBLIC` (function, line 2702) `CJSON_PUBLIC(cJSON *) cJSON_CreateFloatArray(const float *numbers, int count)`
  - `CJSON_PUBLIC` (function, line 2743) `CJSON_PUBLIC(cJSON *) cJSON_CreateDoubleArray(const double *numbers, int count)`
  - `CJSON_PUBLIC` (function, line 2784) `CJSON_PUBLIC(cJSON *) cJSON_CreateStringArray(const char *const *strings, int count)`
  - `cJSON_Duplicate_rec` (function, line 2832) `cJSON *cJSON_Duplicate_rec(const cJSON *item, size_t depth, cJSON_bool recurse)`
  - `skip_oneline_comment` (function, line 2923) `static void skip_oneline_comment(char **input)`
  - `skip_multiline_comment` (function, line 2937) `static void skip_multiline_comment(char **input)`
  - `minify_string` (function, line 2951) `static void minify_string(char **input, char **output)`
  - `CJSON_PUBLIC` (function, line 2977) `CJSON_PUBLIC(void) cJSON_Minify(char *json)`
  - `CJSON_PUBLIC` (function, line 3027) `CJSON_PUBLIC(cJSON_bool) cJSON_IsInvalid(const cJSON *const item)`
  - `CJSON_PUBLIC` (function, line 3037) `CJSON_PUBLIC(cJSON_bool) cJSON_IsFalse(const cJSON *const item)`
  - `CJSON_PUBLIC` (function, line 3047) `CJSON_PUBLIC(cJSON_bool) cJSON_IsTrue(const cJSON *const item)`
  - `CJSON_PUBLIC` (function, line 3057) `CJSON_PUBLIC(cJSON_bool) cJSON_IsBool(const cJSON *const item)`
  - `CJSON_PUBLIC` (function, line 3067) `CJSON_PUBLIC(cJSON_bool) cJSON_IsNull(const cJSON *const item)`
  - `CJSON_PUBLIC` (function, line 3077) `CJSON_PUBLIC(cJSON_bool) cJSON_IsNumber(const cJSON *const item)`
  - `CJSON_PUBLIC` (function, line 3087) `CJSON_PUBLIC(cJSON_bool) cJSON_IsString(const cJSON *const item)`
  - `CJSON_PUBLIC` (function, line 3097) `CJSON_PUBLIC(cJSON_bool) cJSON_IsArray(const cJSON *const item)`
  - `CJSON_PUBLIC` (function, line 3107) `CJSON_PUBLIC(cJSON_bool) cJSON_IsObject(const cJSON *const item)`
  - `CJSON_PUBLIC` (function, line 3117) `CJSON_PUBLIC(cJSON_bool) cJSON_IsRaw(const cJSON *const item)`
  - `CJSON_PUBLIC` (function, line 3127) `CJSON_PUBLIC(cJSON_bool)
cJSON_Compare(const cJSON *const a, const cJSON *const b, const cJSON_bo...`
  - `cJSON_ArrayForEach` (function, line 3214) `cJSON_ArrayForEach(a_element, a)`
  - `cJSON_ArrayForEach` (function, line 3230) `cJSON_ArrayForEach(b_element, b)`
  - `CJSON_PUBLIC` (function, line 3251) `CJSON_PUBLIC(void *) cJSON_malloc(size_t size)`
  - `CJSON_PUBLIC` (function, line 3256) `CJSON_PUBLIC(void) cJSON_free(void *object)`
  - `_CRT_SECURE_NO_DEPRECATE` (macro, line 28) `#define _CRT_SECURE_NO_DEPRECATE`
  - `true` (macro, line 65) `#define true`
  - `false` (macro, line 70) `#define false`
  - `isinf` (macro, line 75) `#define isinf(d)`
  - `isnan` (macro, line 78) `#define isnan(d)`
  - `NAN` (macro, line 83) `#define NAN`
  - `NAN` (macro, line 85) `#define NAN`
  - `internal_malloc` (macro, line 180) `#define internal_malloc`
  - `internal_free` (macro, line 181) `#define internal_free`
  - `internal_realloc` (macro, line 182) `#define internal_realloc`
  - `static_strlen` (macro, line 186) `#define static_strlen(string_literal)`
  - `can_read` (macro, line 302) `#define can_read(buffer, size)`
  - `can_access_at_index` (macro, line 304) `#define can_access_at_index(buffer, index)`
  - `cannot_access_at_index` (macro, line 306) `#define cannot_access_at_index(buffer, index)`
  - `buffer_at_offset` (macro, line 308) `#define buffer_at_offset(buffer)`
  - `cjson_min` (macro, line 1256) `#define cjson_min(a, b)`
- Depends on: `include/cJSON.h`

## include/cJSON.h
- Doc: cJSON: #define cJSON_Invalid (0) #define cJSON_False (1 << 0) #define cJSON_True (1 << 1)...
- Layer: utility
- Language: h
- Symbols:
  - `cJSON` (struct, line 98)
  - `cJSON_Hooks` (struct, line 123)
  - `cJSON_bool` (type_alias, line 130) `typedef int cJSON_bool;`
  - `cJSON_Parse` (function, line 152) `* cJSON_Parse (with cJSON_Delete) and cJSON_Print (with stdlib free, cJSON_Hooks.free_fn, or * cJSON_free as...`
  - `cJSON_GetErrorPtr` (function, line 161) `* a pointer to the error so will match cJSON_GetErrorPtr(). */ CJSON_PUBLIC(cJSON *) cJSON_ParseWithOpts(const char...`
  - `that` (function, line 247) `* that (item->type & cJSON_StringIsConst) is zero before writing to `item->string` */ CJSON_PUBLIC(cJSON_bool)...`
  - `sensitive` (function, line 286) `* sensitive (1) or case insensitive (0) */ CJSON_PUBLIC(cJSON_bool) cJSON_Compare(const cJSON *const a, const cJSON...`
  - `next` (variable, line 27) `extern "C" { #endif #if !defined(__WINDOWS__) && \ (defined(WIN32) || defined(WIN64) || defined(_MSC_VER) ||...`
  - `cJSON__h` (macro, line 24) `#define cJSON__h`
  - `__WINDOWS__` (macro, line 33) `#define __WINDOWS__`
  - `CJSON_CDECL` (macro, line 49) `#define CJSON_CDECL`
  - `CJSON_STDCALL` (macro, line 50) `#define CJSON_STDCALL`
  - `CJSON_EXPORT_SYMBOLS` (macro, line 54) `#define CJSON_EXPORT_SYMBOLS`
  - `CJSON_PUBLIC` (macro, line 58) `#define CJSON_PUBLIC(type)`
  - `CJSON_PUBLIC` (macro, line 60) `#define CJSON_PUBLIC(type)`
  - `CJSON_PUBLIC` (macro, line 62) `#define CJSON_PUBLIC(type)`
  - `CJSON_CDECL` (macro, line 65) `#define CJSON_CDECL`
  - `CJSON_STDCALL` (macro, line 66) `#define CJSON_STDCALL`
  - `CJSON_PUBLIC` (macro, line 70) `#define CJSON_PUBLIC(type)`
  - `CJSON_PUBLIC` (macro, line 72) `#define CJSON_PUBLIC(type)`
  - `CJSON_VERSION_MAJOR` (macro, line 77) `#define CJSON_VERSION_MAJOR`
  - `CJSON_VERSION_MINOR` (macro, line 78) `#define CJSON_VERSION_MINOR`
  - `CJSON_VERSION_PATCH` (macro, line 79) `#define CJSON_VERSION_PATCH`
  - `cJSON_Invalid` (macro, line 84) `#define cJSON_Invalid`
  - `cJSON_False` (macro, line 85) `#define cJSON_False`
  - `cJSON_True` (macro, line 86) `#define cJSON_True`
  - `cJSON_NULL` (macro, line 87) `#define cJSON_NULL`
  - `cJSON_Number` (macro, line 88) `#define cJSON_Number`
  - `cJSON_String` (macro, line 89) `#define cJSON_String`
  - `cJSON_Array` (macro, line 90) `#define cJSON_Array`
  - `cJSON_Object` (macro, line 91) `#define cJSON_Object`
  - `cJSON_Raw` (macro, line 92) `#define cJSON_Raw`
  - `cJSON_IsReference` (macro, line 94) `#define cJSON_IsReference`
  - `cJSON_StringIsConst` (macro, line 95) `#define cJSON_StringIsConst`
  - `CJSON_NESTING_LIMIT` (macro, line 136) `#define CJSON_NESTING_LIMIT`
  - `CJSON_CIRCULAR_LIMIT` (macro, line 142) `#define CJSON_CIRCULAR_LIMIT`
  - `cJSON_SetIntValue` (macro, line 312) `#define cJSON_SetIntValue(object, number)`
  - `cJSON_SetNumberValue` (macro, line 316) `#define cJSON_SetNumberValue(object, number)`
  - `cJSON_SetBoolValue` (macro, line 324) `#define cJSON_SetBoolValue(object, boolValue)`
  - `cJSON_ArrayForEach` (macro, line 331) `#define cJSON_ArrayForEach(element, array)`
- Imported by: `include/beacon_common.c`, `include/cJSON.c`

## include/certificate_pinning___tofu.h
- Layer: utility
- Language: h
- Symbols:
  - `certificate_pinning___tofu_process` (function, line 4) `bool certificate_pinning___tofu_process(void);`
  - `CERTIFICATE_PINNING___TOFU_H` (macro, line 2) `#define CERTIFICATE_PINNING___TOFU_H`
- Imported by: `mutants/src/certificate_pinning___tofu.c`, `src/certificate_pinning___tofu.c`

## include/command_execution_via_execve.h
- Layer: utility
- Language: h
- Symbols:
  - `command_execution_via_execve_process` (function, line 4) `bool command_execution_via_execve_process(void);`
  - `COMMAND_EXECUTION_VIA_EXECVE_H` (macro, line 2) `#define COMMAND_EXECUTION_VIA_EXECVE_H`
- Imported by: `mutants/src/command_execution_via_execve.c`, `src/command_execution_via_execve.c`

## include/config.c
- Doc: slurp: declared in the schema.
- Layer: infrastructure
- Language: c
- Symbols:
  - `slurp` (function, line 24) `static char *slurp(const char *path, size_t *out_len)`
  - `skip_ws` (function, line 56) `static const char *skip_ws(const char *p, const char *end)`
  - `read_string` (function, line 66) `static int read_string(const char **pp, const char *end, char *out, size_t outsz)`
  - `read_int` (function, line 113) `static int read_int(const char **pp, const char *end, int *out)`
  - `read_bool` (function, line 137) `static int read_bool(const char **pp, const char *end, int *out)`
  - `expect` (function, line 156) `static int expect(const char **pp, const char *end, char c)`
  - `find_matching_brace` (function, line 167) `static const char *find_matching_brace(const char *p, const char *end)`
  - `skip_value` (function, line 203) `static const char *skip_value(const char *p, const char *end)`
  - `hex_to_bytes` (function, line 269) `static int hex_to_bytes(const char *hex, uint8_t *out, size_t outlen)`
  - `hmac_sha256` (function, line 292) `static void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,...`
  - `hkdf_extract` (function, line 299) `static void hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len...`
  - `hkdf_expand` (function, line 305) `static void hkdf_expand(const uint8_t *prk, size_t prk_len, const uint8_t *info, size_t info_len,...`
  - `hkdf_sha256` (function, line 337) `static void hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,...`
  - `derive_keys_from_master` (function, line 345) `static void derive_keys_from_master(bsb_config_t *cfg)`
  - `parse_c2` (function, line 375) `static void parse_c2(const char *p, const char *end, bsb_config_t *cfg)`
  - `parse_crypto` (function, line 419) `static void parse_crypto(const char *p, const char *end, bsb_config_t *cfg)`
  - `parse_timing` (function, line 474) `static void parse_timing(const char *p, const char *end, bsb_config_t *cfg)`
  - `parse_network` (function, line 518) `static void parse_network(const char *p, const char *end, bsb_config_t *cfg)`
  - `parse_bof` (function, line 586) `static void parse_bof(const char *p, const char *end, bsb_config_t *cfg)`
  - `parse_stealth` (function, line 620) `static void parse_stealth(const char *p, const char *end, bsb_config_t *cfg)`
  - `parse_backoff` (function, line 674) `static void parse_backoff(const char *p, const char *end, bsb_config_t *cfg)`
  - `bsb_config_load` (function, line 709) `int bsb_config_load(const char *path, bsb_config_t *cfg, char *err, size_t errlen)`
  - `binary_dir` (function, line 860) `static const char *binary_dir(char *out, size_t outsz)`
  - `bsb_config_load_default` (function, line 882) `int bsb_config_load_default(bsb_config_t *cfg, char *err, size_t errlen)`
  - `bsb_config_sleep_seconds` (function, line 915) `int bsb_config_sleep_seconds(const bsb_config_t *cfg)`
  - `_POSIX_C_SOURCE` (macro, line 13) `#define _POSIX_C_SOURCE`
  - `HKDF_SALT` (macro, line 288) `#define HKDF_SALT`
  - `HKDF_INFO_ENC` (macro, line 289) `#define HKDF_INFO_ENC`
  - `HKDF_INFO_HMAC` (macro, line 290) `#define HKDF_INFO_HMAC`
- Depends on: `include/config.h`

## include/config.h
- Doc: bsb_config_load: Load config from path.
- Layer: infrastructure
- Language: h
- Symbols:
  - `bsb_c2_t` (struct, line 30)
  - `bsb_crypto_t` (struct, line 38)
  - `bsb_timing_t` (struct, line 48)
  - `bsb_network_t` (struct, line 56)
  - `bsb_bof_t` (struct, line 64)
  - `bsb_stealth_t` (struct, line 70)
  - `bsb_backoff_config_t` (struct, line 80)
  - `bsb_config_t` (struct, line 86)
  - `bsb_config_load` (function, line 100) `int bsb_config_load(const char *path, bsb_config_t *cfg, char *err, size_t errlen);`
  - `bsb_config_load_default` (function, line 103) `int bsb_config_load_default(bsb_config_t *cfg, char *err, size_t errlen);`
  - `bsb_config_sleep_seconds` (function, line 106) `int bsb_config_sleep_seconds(const bsb_config_t *cfg);`
  - `BSB_CONFIG_H` (macro, line 14) `#define BSB_CONFIG_H`
  - `BSB_CONFIG_PATH_DEFAULT` (macro, line 19) `#define BSB_CONFIG_PATH_DEFAULT`
  - `BSB_CONFIG_PATH_ENV` (macro, line 20) `#define BSB_CONFIG_PATH_ENV`
  - `BSB_MAX_URL` (macro, line 21) `#define BSB_MAX_URL`
  - `BSB_MAX_URI` (macro, line 22) `#define BSB_MAX_URI`
  - `BSB_MAX_CLIENT_ID` (macro, line 23) `#define BSB_MAX_CLIENT_ID`
  - `BSB_AES_KEY_HEX_LEN` (macro, line 24) `#define BSB_AES_KEY_HEX_LEN`
  - `BSB_AES_KEY_BYTES` (macro, line 25) `#define BSB_AES_KEY_BYTES`
  - `BSB_MAX_USER_AGENTS` (macro, line 26) `#define BSB_MAX_USER_AGENTS`
  - `BSB_USER_AGENT_LEN` (macro, line 27) `#define BSB_USER_AGENT_LEN`
  - `BSB_REPORT_URI_DEFAULT` (macro, line 28) `#define BSB_REPORT_URI_DEFAULT`
- Imported by: `include/beacon_common.h`, `include/config.c`, `mutants/tests/config_harness.c`, `tests/config_harness.c`, `tests/test_certificate_pinning_c.c`, `tests/test_hkdf_key_derivation_c.c`

## include/config_autogen.c
- Doc: slurp: Auto-generated C config parser from config/schema.json DO NOT EDIT MANUALLY - run...
- Layer: infrastructure
- Language: c
- Symbols:
  - `slurp` (function, line 16) `static char *slurp(const char *path, size_t *out_len)`
  - `skip_ws` (function, line 34) `static const char *skip_ws(const char *p, const char *end)`
  - `read_string` (function, line 40) `static int read_string(const char **pp, const char *end, char *out, size_t outsz)`
  - `read_int` (function, line 68) `static int read_int(const char **pp, const char *end, int *out)`
  - `read_bool` (function, line 85) `static int read_bool(const char **pp, const char *end, int *out)`
  - `expect` (function, line 93) `static int expect(const char **pp, const char *end, char c)`
  - `find_matching_brace` (function, line 101) `static const char *find_matching_brace(const char *p, const char *end)`
  - `skip_value` (function, line 123) `static const char *skip_value(const char *p, const char *end)`
  - `hex_to_bytes` (function, line 165) `static int hex_to_bytes(const char *hex, uint8_t *out, size_t outlen)`
  - `parse_c2` (function, line 177) `static void parse_c2(const char *p, const char *end, bsb_config_t *cfg)`
  - `parse_crypto` (function, line 206) `static void parse_crypto(const char *p, const char *end, bsb_config_t *cfg)`
  - `parse_timing` (function, line 227) `static void parse_timing(const char *p, const char *end, bsb_config_t *cfg)`
  - `parse_network` (function, line 260) `static void parse_network(const char *p, const char *end, bsb_config_t *cfg)`
  - `parse_bof` (function, line 300) `static void parse_bof(const char *p, const char *end, bsb_config_t *cfg)`
  - `parse_backoff` (function, line 325) `static void parse_backoff(const char *p, const char *end, bsb_config_t *cfg)`
  - `parse_server` (function, line 350) `static void parse_server(const char *p, const char *end, bsb_config_t *cfg)`
  - `bsb_config_load` (function, line 375) `int bsb_config_load(const char *path, bsb_config_t *cfg, char *err, size_t errlen)`
  - `_POSIX_C_SOURCE` (macro, line 5) `#define _POSIX_C_SOURCE`
- Depends on: `include/config_autogen.h`

## include/config_autogen.h
- Doc: bsb_config_load: } bsb_server_t; typedef struct { bsb_c2_t c2; bsb_crypto_t crypto; bsb_timing_t...
- Layer: infrastructure
- Language: h
- Symbols:
  - `bsb_c2_t` (struct, line 11)
  - `bsb_crypto_t` (struct, line 21)
  - `bsb_timing_t` (struct, line 28)
  - `bsb_network_t` (struct, line 35)
  - `bsb_bof_t` (struct, line 42)
  - `bsb_backoff_t` (struct, line 47)
  - `bsb_server_t` (struct, line 52)
  - `bsb_config_t` (struct, line 57)
  - `bsb_config_load` (function, line 69) `int bsb_config_load(const char *path, bsb_config_t *cfg, char *err, size_t errlen);`
  - `bsb_config_load_default` (function, line 72) `int bsb_config_load_default(bsb_config_t *cfg, char *err, size_t errlen);`
  - `bsb_config_sleep_seconds` (function, line 75) `int bsb_config_sleep_seconds(const bsb_config_t *cfg);`
  - `BSB_CONFIG_AUTOGEN_H` (macro, line 6) `#define BSB_CONFIG_AUTOGEN_H`
- Imported by: `include/config_autogen.c`

## include/config_py.py
- Doc: Python loader for BSB JSON config files.
- Layer: infrastructure
- Language: py
- Symbols:
  - `_derive_keys` (function, line 73) `def _derive_keys(master_key_bytes)`
  - `_deep_merge` (function, line 92) `def _deep_merge(base, overlay)`
  - `load_config` (function, line 102) `def load_config(path)`
- Imported by: `c2/server.py`, `mutants/tests/test_certificate_pinning.py`, `tests/test_c2_beacon_bof_integration.py`, `tests/test_certificate_pinning.py`, `tests/test_hkdf_key_derivation.py`, `tests/test_iv_generation.py`, `tests/test_replay_protection.py`, `tests/test_runtime_random.py`

## include/config_py_autogen.py
- Doc: Auto-generated Python config loader from config/schema.json DO NOT EDIT MANUALLY - run...
- Layer: infrastructure
- Language: py
- Symbols:
  - `_derive_keys` (function, line 59) `def _derive_keys(master_key_bytes)`
  - `_deep_merge` (function, line 80) `def _deep_merge(base, overlay)`
  - `load_config` (function, line 89) `def load_config(path)`

## include/containerized_build_+_sbom.h
- Layer: infrastructure
- Language: h
- Symbols:
  - `CONTAINERIZED_BUILD_` (macro, line 2) `#define CONTAINERIZED_BUILD_`
- Imported by: `mutants/src/containerized_build_+_sbom.c`, `src/containerized_build_+_sbom.c`

## include/hkdf_key_derivation.h
- Layer: utility
- Language: h
- Symbols:
  - `hkdf_key_derivation_process` (function, line 4) `bool hkdf_key_derivation_process(void);`
  - `HKDF_KEY_DERIVATION_H` (macro, line 2) `#define HKDF_KEY_DERIVATION_H`
- Imported by: `mutants/src/hkdf_key_derivation.c`, `src/hkdf_key_derivation.c`

## include/iv_generation_with_entropy_verification.h
- Layer: utility
- Language: h
- Symbols:
  - `iv_generation_with_entropy_verification_process` (function, line 4) `bool iv_generation_with_entropy_verification_process(void);`
  - `IV_GENERATION_WITH_ENTROPY_VERIFICATION_H` (macro, line 2) `#define IV_GENERATION_WITH_ENTROPY_VERIFICATION_H`
- Imported by: `mutants/src/iv_generation_with_entropy_verification.c`, `src/iv_generation_with_entropy_verification.c`

## include/mutation_testing_integration.h
- Layer: testing
- Language: h
- Symbols:
  - `mutation_testing_integration_process` (function, line 4) `bool mutation_testing_integration_process(void);`
  - `MUTATION_TESTING_INTEGRATION_H` (macro, line 2) `#define MUTATION_TESTING_INTEGRATION_H`
- Imported by: `mutants/src/mutation_testing_integration.c`, `src/mutation_testing_integration.c`

## include/pre-commit_+_ci_hardening.h
- Layer: utility
- Language: h
- Symbols:
  - `PRE` (macro, line 2) `#define PRE`
- Imported by: `mutants/src/pre-commit_+_ci_hardening.c`, `src/pre-commit_+_ci_hardening.c`

## include/replay_protection.h
- Layer: utility
- Language: h
- Symbols:
  - `replay_protection_process` (function, line 4) `bool replay_protection_process(void);`
  - `REPLAY_PROTECTION_H` (macro, line 2) `#define REPLAY_PROTECTION_H`
- Imported by: `mutants/src/replay_protection.c`, `src/replay_protection.c`

## include/socks5___http_proxy_support.h
- Layer: presentation
- Language: h
- Symbols:
  - `socks5___http_proxy_support_process` (function, line 4) `bool socks5___http_proxy_support_process(void);`
  - `SOCKS5___HTTP_PROXY_SUPPORT_H` (macro, line 2) `#define SOCKS5___HTTP_PROXY_SUPPORT_H`
- Imported by: `mutants/src/socks5___http_proxy_support.c`, `src/socks5___http_proxy_support.c`

## include/structured_jsonl_logging.h
- Layer: infrastructure
- Language: h
- Symbols:
  - `structured_jsonl_logging_process` (function, line 4) `bool structured_jsonl_logging_process(void);`
  - `STRUCTURED_JSONL_LOGGING_H` (macro, line 2) `#define STRUCTURED_JSONL_LOGGING_H`
- Imported by: `mutants/src/structured_jsonl_logging.c`, `src/structured_jsonl_logging.c`

## include/tls_client_certificate_authentication.h
- Layer: infrastructure
- Language: h
- Symbols:
  - `tls_client_certificate_authentication_process` (function, line 4) `bool tls_client_certificate_authentication_process(void);`
  - `TLS_CLIENT_CERTIFICATE_AUTHENTICATION_H` (macro, line 2) `#define TLS_CLIENT_CERTIFICATE_AUTHENTICATION_H`
- Imported by: `mutants/src/tls_client_certificate_authentication.c`, `src/tls_client_certificate_authentication.c`

## include/unified_config_schema.h
- Layer: infrastructure
- Language: h
- Symbols:
  - `unified_config_schema_process` (function, line 4) `bool unified_config_schema_process(void);`
  - `UNIFIED_CONFIG_SCHEMA_H` (macro, line 2) `#define UNIFIED_CONFIG_SCHEMA_H`
- Imported by: `mutants/src/unified_config_schema.c`, `src/unified_config_schema.c`


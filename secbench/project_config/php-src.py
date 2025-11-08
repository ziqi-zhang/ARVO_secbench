binary_path = [
    "/src/php-src/sapi/cli/php"
]

fuzz_target_source_code = {
    "php-fuzz-execute": r"""
#include "fuzzer-execute-common.h"

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
        if (Size > MAX_SIZE) {
                /* Large inputs have a large impact on fuzzer performance,
                 * but are unlikely to be necessary to reach new codepaths. */
                return 0;
        }

        steps_left = MAX_STEPS;
        fuzzer_do_request_from_buffer(
                FILE_NAME, (const char *) Data, Size, /* execute */ 1, /* before_shutdown */ NULL);

        return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
        fuzzer_init_php_for_execute(NULL);
        return 0;
}
    """,
    "php-fuzz-function-jit": r"""
#include "fuzzer-execute-common.h"

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
        if (Size > MAX_SIZE) {
                /* Large inputs have a large impact on fuzzer performance,
                 * but are unlikely to be necessary to reach new codepaths. */
                return 0;
        }

        zend_string *jit_option = ZSTR_INIT_LITERAL("opcache.jit", 1);

        /* First run without JIT to determine whether we bail out. We should not run JITed code if
         * we bail out here, as the JIT code may loop infinitely. */
        steps_left = MAX_STEPS;
        bailed_out = false;
        zend_alter_ini_entry_chars(
                jit_option, "off", sizeof("off")-1, PHP_INI_USER, PHP_INI_STAGE_RUNTIME);
        fuzzer_do_request_from_buffer(
                FILE_NAME, (const char *) Data, Size, /* execute */ 1, opcache_invalidate);

        if (!bailed_out) {
                steps_left = MAX_STEPS;
                zend_alter_ini_entry_chars(jit_option,
                        "function", sizeof("function")-1, PHP_INI_USER, PHP_INI_STAGE_RUNTIME);
                zend_execute_ex = orig_execute_ex;
                fuzzer_do_request_from_buffer(
                        FILE_NAME, (const char *) Data, Size, /* execute */ 1, opcache_invalidate);
                zend_execute_ex = fuzzer_execute_ex;
        }

        zend_string_release(jit_option);

        return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
        char *opcache_path = get_opcache_path();
        assert(opcache_path && "Failed to determine opcache path");

        char ini_buf[512];
        snprintf(ini_buf, sizeof(ini_buf),
                "zend_extension=%s\n"
                "opcache.validate_timestamps=0\n"
                "opcache.file_update_protection=0\n"
                "opcache.jit_buffer_size=256M",
                opcache_path);
        free(opcache_path);

        create_file();
        fuzzer_init_php_for_execute(ini_buf);
        return 0;
}
    """,
    "php-fuzz-mbstring": r"""
#include "zend.h"
#include "fuzzer.h"
#include "fuzzer-sapi.h"
#include "ext/mbstring/mbstring.h"

zend_string* convert_encoding(const uint8_t *Data, size_t Size, const mbfl_encoding *FromEncoding, const mbfl_encoding *ToEncoding, size_t BufSize, unsigned int *NumErrors)
{
        uint32_t *wchar_buf = ecalloc(BufSize, sizeof(uint32_t));
        unsigned int state = 0;

        mb_convert_buf buf;
        mb_convert_buf_init(&buf, Size, '?', MBFL_OUTPUTFILTER_ILLEGAL_MODE_CHAR);

        while (Size) {
                size_t out_len = FromEncoding->to_wchar((unsigned char**)&Data, &Size, wchar_buf, BufSize, &state);
                ZEND_ASSERT(out_len <= BufSize);
                ToEncoding->from_wchar(wchar_buf, out_len, &buf, !Size);
        }

        *NumErrors = buf.errors;
        zend_string *result = mb_convert_buf_result(&buf, ToEncoding);
        efree(wchar_buf);
        return result;
}

void assert_zend_string_eql(zend_string *str1, zend_string *str2)
{
        ZEND_ASSERT(ZSTR_LEN(str1) == ZSTR_LEN(str2));
        for (int i = 0; i < ZSTR_LEN(str1); i++) {
                ZEND_ASSERT(ZSTR_VAL(str1)[i] == ZSTR_VAL(str2)[i]);
        }
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
        const uint8_t *Comma1 = memchr(Data, ',', Size);
        if (!Comma1) {
                return 0;
        }

        size_t ToEncodingNameLen = Comma1 - Data;
        char *ToEncodingName = estrndup((char *) Data, ToEncodingNameLen);
        Data = Comma1 + 1;
        Size -= ToEncodingNameLen + 1;

        const uint8_t *Comma2 = memchr(Data, ',', Size);
        if (!Comma2) {
                efree(ToEncodingName);
                return 0;
        }

        size_t FromEncodingNameLen = Comma2 - Data;
        char *FromEncodingName = estrndup((char *) Data, FromEncodingNameLen);
        Data = Comma2 + 1;
        Size -= FromEncodingNameLen + 1;

        const mbfl_encoding *ToEncoding = mbfl_name2encoding(ToEncodingName);
        const mbfl_encoding *FromEncoding = mbfl_name2encoding(FromEncodingName);

        if (!ToEncoding || !FromEncoding || Size < 2 || fuzzer_request_startup() == FAILURE) {
                efree(ToEncodingName);
                efree(FromEncodingName);
                return 0;
        }

        /* Rather than converting an entire (possibly very long) string at once, mbstring converts
         * strings 'chunk by chunk'; the decoder will run until it fills up its output buffer with
         * wchars, then the encoder will process those wchars, then the decoder runs again until it
         * again fills up its output buffer, and so on
         *
         * The most error-prone part of the decoder/encoder code is where we exit a decoder/encoder
         * function and save its state to allow later resumption
         * To stress-test that aspect of the decoders/encoders, try performing an encoding conversion
         * operation with different, random buffer sizes
         * If the code is correct, the result should always be the same either way */
        size_t bufsize1 = *Data++;
        size_t bufsize2 = *Data++;
        bufsize1 = MAX(bufsize1, MBSTRING_MIN_WCHAR_BUFSIZE);
        bufsize2 = MAX(bufsize2, MBSTRING_MIN_WCHAR_BUFSIZE);
        Size -= 2;

        unsigned int errors1 = 0, errors2 = 0;

        zend_string *Result1 = convert_encoding(Data, Size, FromEncoding, ToEncoding, bufsize1, &errors1);
        zend_string *Result2 = convert_encoding(Data, Size, FromEncoding, ToEncoding, bufsize2, &errors2);

        assert_zend_string_eql(Result1, Result2);
        ZEND_ASSERT(errors1 == errors2);

        /* For some text encodings, we have specialized validation functions. These should always be
         * stricter than the conversion functions; if the conversion function receives invalid input
         * and emits an error marker (MBFL_BAD_INPUT), then the validation function should always
         * return false. However, if the conversion function does not emit any error marker, it may
         * still happen in some cases that the validation function returns false. */
        if (FromEncoding->check != NULL) {
                bool good = FromEncoding->check((unsigned char*)Data, Size);
                if (errors1 > 0) {
                        ZEND_ASSERT(!good);
                }
        }

        zend_string_release(Result1);
        zend_string_release(Result2);
        efree(ToEncodingName);
        efree(FromEncodingName);

        fuzzer_request_shutdown();
        return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
        fuzzer_init_php(NULL);
        return 0;
}
    """,
    "php-fuzz-parser": r"""
#include <main/php.h>
#include <main/php_main.h>
#include <main/SAPI.h>
#include <ext/standard/info.h>
#include <ext/standard/php_var.h>
#include <main/php_variables.h>

#include "fuzzer.h"
#include "fuzzer-sapi.h"

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
        if (Size > 6 * 1024) {
                /* Large inputs have a large impact on fuzzer performance and may cause stack overflows,
                 * but are unlikely to be necessary to reach new codepaths. */
                return 0;
        }

        fuzzer_do_request_from_buffer(
                "fuzzer.php", (const char *) Data, Size, /* execute */ 0, /* before_shutdown */ NULL);

        return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
        /* Compilation will often trigger fatal errors.
         * Use tracked allocation mode to avoid leaks in that case. */
        putenv("USE_TRACKED_ALLOC=1");

        fuzzer_init_php(NULL);

        /* fuzzer_shutdown_php(); */
        return 0;
}
    """,
    "php-fuzz-tracing-jit": r"""
#include "fuzzer-execute-common.h"

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
        if (Size > MAX_SIZE) {
                /* Large inputs have a large impact on fuzzer performance,
                 * but are unlikely to be necessary to reach new codepaths. */
                return 0;
        }

        zend_string *jit_option = ZSTR_INIT_LITERAL("opcache.jit", 1);

        /* First run without JIT to determine whether we bail out. We should not run JITed code if
         * we bail out here, as the JIT code may loop infinitely. */
        steps_left = MAX_STEPS;
        bailed_out = false;
        zend_alter_ini_entry_chars(
                jit_option, "off", sizeof("off")-1, PHP_INI_USER, PHP_INI_STAGE_RUNTIME);
        fuzzer_do_request_from_buffer(
                FILE_NAME, (const char *) Data, Size, /* execute */ 1, opcache_invalidate);

        if (!bailed_out) {
                steps_left = MAX_STEPS;
                zend_alter_ini_entry_chars(jit_option,
                        "tracing", sizeof("tracing")-1, PHP_INI_USER, PHP_INI_STAGE_RUNTIME);
                zend_execute_ex = orig_execute_ex;
                /* Trace & compile */
                fuzzer_do_request_from_buffer(
                        FILE_NAME, (const char *) Data, Size, /* execute */ 1, NULL);
                /* Execute trace */
                fuzzer_do_request_from_buffer(
                        FILE_NAME, (const char *) Data, Size, /* execute */ 1, opcache_invalidate);
                zend_execute_ex = fuzzer_execute_ex;
        }

        zend_string_release(jit_option);

        return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
        char *opcache_path = get_opcache_path();
        assert(opcache_path && "Failed to determine opcache path");

        char ini_buf[512];
        snprintf(ini_buf, sizeof(ini_buf),
                "zend_extension=%s\n"
                "opcache.validate_timestamps=0\n"
                "opcache.file_update_protection=0\n"
                "opcache.validate_timestamps=0\n"
                "opcache.file_update_protection=0\n"
                "opcache.jit_buffer_size=256M\n"
                "opcache.jit_hot_func=1\n"
                "opcache.jit_hot_loop=1\n"
                "opcache.jit_hot_return=1\n"
                "opcache.jit_hot_side_exit=1\n"
                "opcache.jit_max_root_traces=32768",
                opcache_path);
        free(opcache_path);

        create_file();
        fuzzer_init_php_for_execute(ini_buf);
        return 0;
}
    """,
    "php-fuzz-unserialize": r"""
#include "fuzzer.h"

#include "Zend/zend.h"
#include "main/php_config.h"
#include "main/php_main.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

#include "fuzzer-sapi.h"

#include "ext/standard/php_var.h"

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
        unsigned char *orig_data = malloc(Size+1);
        memcpy(orig_data, Data, Size);
        orig_data[Size] = '\0';

        if (fuzzer_request_startup() == FAILURE) {
                return 0;
        }

        fuzzer_setup_dummy_frame();

        {
                const unsigned char *data = orig_data;
                zval result;
                ZVAL_UNDEF(&result);

                php_unserialize_data_t var_hash;
                PHP_VAR_UNSERIALIZE_INIT(var_hash);
                php_var_unserialize(&result, (const unsigned char **) &data, data + Size, &var_hash);
                PHP_VAR_UNSERIALIZE_DESTROY(var_hash);

                zval_ptr_dtor(&result);
        }

        free(orig_data);

        fuzzer_request_shutdown();
        return 0;
}
int LLVMFuzzerInitialize(int *argc, char ***argv) {
        fuzzer_init_php(NULL);

        /* fuzzer_shutdown_php(); */
        return 0;
}
    """,
    "php-unserializehash": r"""
#include "fuzzer.h"

#include "Zend/zend.h"
#include "main/php_config.h"
#include "main/php_main.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

#include "fuzzer-sapi.h"

#include "ext/standard/php_var.h"

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t FullSize) {
        const uint8_t *Start = memchr(Data, '|', FullSize);
        if (!Start) {
                return 0;
        }
        ++Start;

        size_t Size = (Data + FullSize) - Start;
        unsigned char *orig_data = malloc(Size+1);
        memcpy(orig_data, Start, Size);
        orig_data[Size] = '\0';

        if (fuzzer_request_startup() == FAILURE) {
                return 0;
        }

        fuzzer_setup_dummy_frame();

        {
                const unsigned char *data = orig_data;
                zval result;
                ZVAL_UNDEF(&result);

                php_unserialize_data_t var_hash;
                PHP_VAR_UNSERIALIZE_INIT(var_hash);
                php_var_unserialize(&result, (const unsigned char **) &data, data + Size, &var_hash);
                PHP_VAR_UNSERIALIZE_DESTROY(var_hash);

                if (Z_TYPE(result) == IS_OBJECT
                        && zend_string_equals_literal(Z_OBJCE(result)->name, "HashContext")) {
                        zval args[2];
                        ZVAL_COPY_VALUE(&args[0], &result);
                        ZVAL_STRINGL(&args[1], (char *) Data, (Start - Data) - 1);
                        fuzzer_call_php_func_zval("hash_update", 2, args);
                        zval_ptr_dtor(&args[1]);
                        fuzzer_call_php_func_zval("hash_update", 2, args);
                        zval_ptr_dtor(&args[1]);
                        fuzzer_call_php_func_zval("hash_final", 1, args);
                }

                zval_ptr_dtor(&result);
        }

        free(orig_data);

        fuzzer_request_shutdown();
        return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
        fuzzer_init_php(NULL);

        /* fuzzer_shutdown_php(); */
        return 0;
}
    """,
    "php-fuzz-exif": r"""
#include "fuzzer.h"

#include "Zend/zend.h"
#include "main/php_config.h"
#include "main/php_main.h"
#include "ext/standard/php_var.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>

#include "fuzzer-sapi.h"

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
#if HAVE_EXIF
        php_stream *stream;
        zval stream_zv;

        if (Size > 256 * 1024) {
                /* Large inputs have a large impact on fuzzer performance,
                 * but are unlikely to be necessary to reach new codepaths. */
                return 0;
        }

        if (fuzzer_request_startup() == FAILURE) {
                return 0;
        }

        stream = php_stream_memory_create(TEMP_STREAM_DEFAULT);
        php_stream_write(stream, (const char *) Data, Size);
        php_stream_to_zval(stream, &stream_zv);

        fuzzer_call_php_func_zval("exif_read_data", 1, &stream_zv);

        zval_ptr_dtor(&stream_zv);

        /* cleanup */
        php_request_shutdown(NULL);

        return 0;
#else
        fprintf(stderr, "\n\nERROR:\nPHP built without EXIF, recompile with --enable-exif to use this fuzzer\n");
        exit(1);
#endif
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
        fuzzer_init_php(NULL);

        /* fuzzer_shutdown_php(); */
        return 0;
}
    """,
    "php-fuzz-json": r"""
#include "fuzzer.h"

#include "Zend/zend.h"
#include "main/php_config.h"
#include "main/php_main.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

#include "fuzzer-sapi.h"
#include "ext/json/php_json_parser.h"

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
        char *data = malloc(Size+1);
        memcpy(data, Data, Size);
        data[Size] = '\0';

        if (fuzzer_request_startup() == FAILURE) {
                return 0;
        }

        for (int option = 0; option <=1; ++option) {
                zval result;
                php_json_parser parser;
                php_json_parser_init(&parser, &result, data, Size, option, 10);
                if (php_json_yyparse(&parser) == SUCCESS) {
                        zval_ptr_dtor(&result);
                }
        }

        php_request_shutdown(NULL);

        free(data);
        return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
        fuzzer_init_php(NULL);

        /* fuzzer_shutdown_php(); */
        return 0;
}
    """
}
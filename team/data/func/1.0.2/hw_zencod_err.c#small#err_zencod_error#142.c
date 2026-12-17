static void ERR_ZENCOD_error(int function, int reason, char *file, int line)
{
    if (ZENCOD_lib_error_code == 0)
        ZENCOD_lib_error_code = ERR_get_next_error_library();
    ERR_PUT_error(ZENCOD_lib_error_code, function, reason, file, line);
}

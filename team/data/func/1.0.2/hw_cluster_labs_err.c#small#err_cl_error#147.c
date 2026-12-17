static void ERR_CL_error(int function, int reason, char *file, int line)
{
    if (CL_lib_error_code == 0)
        CL_lib_error_code = ERR_get_next_error_library();
    ERR_PUT_error(CL_lib_error_code, function, reason, file, line);
}

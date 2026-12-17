static void ERR_IBMCA_error(int function, int reason, char *file, int line)
{
    if (IBMCA_lib_error_code == 0)
        IBMCA_lib_error_code = ERR_get_next_error_library();
    ERR_PUT_error(IBMCA_lib_error_code, function, reason, file, line);
}

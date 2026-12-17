static int check_time_format(const char *str)
{
    return ASN1_TIME_set_string(NULL, str);
}

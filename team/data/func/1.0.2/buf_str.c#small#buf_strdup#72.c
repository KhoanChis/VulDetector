char *BUF_strdup(const char *str)
{
    if (str == NULL)
        return (NULL);
    return BUF_strndup(str, strlen(str));
}

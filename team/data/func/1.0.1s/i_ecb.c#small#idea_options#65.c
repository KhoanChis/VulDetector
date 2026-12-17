const char *idea_options(void)
{
    if (sizeof(short) != sizeof(IDEA_INT))
        return ("idea(int)");
    else
        return ("idea(short)");
}

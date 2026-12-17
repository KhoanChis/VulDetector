void callback(type, num)
int type, num;
{
    if (type == 0)
        fprintf(stderr, ".");
    else if (type == 1)
        fprintf(stderr, "+");
    else if (type == 2)
        fprintf(stderr, "*");
    fflush(stderr);
}

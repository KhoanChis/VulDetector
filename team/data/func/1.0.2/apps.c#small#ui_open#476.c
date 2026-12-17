static int ui_open(UI *ui)
{
    return UI_method_get_opener(UI_OpenSSL())(ui);
}

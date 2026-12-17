void policy_node_free(X509_POLICY_NODE *node)
{
    OPENSSL_free(node);
}

/* Personal-store client authentication used by azvpnd. Included by cryptoapi.c. */
#include <openssl/x509v3.h>
#include <sddl.h>
#include <wtsapi32.h>

static bool
azvpn_token_matches(HANDLE token, PSID expected)
{
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, NULL, 0, &size);
    TOKEN_USER *user = malloc(size);
    bool matches = user && GetTokenInformation(token, TokenUser, user, size, &size)
                   && EqualSid(user->User.Sid, expected);
    free(user);
    return matches;
}

/* The SID and logon session come from the authenticated daemon pipe peer.
 * Only certificate store access and CNG signing run in the user's context. */
static bool
azvpn_enter_user(HANDLE *token)
{
    const wchar_t *sid = _wgetenv(L"AZVPN_CERT_CALLER_SID");
    const wchar_t *session = _wgetenv(L"AZVPN_CERT_CALLER_SESSION");
    PSID expected = NULL;
    HANDLE current = NULL;
    wchar_t *end = NULL;
    if (!sid || !session || !ConvertStringSidToSidW(sid, &expected))
        return false;

    unsigned long id = wcstoul(session, &end, 10);
    bool ok = false;
    if (end != session && *end == 0
        && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &current))
    {
        if (azvpn_token_matches(current, expected))
            ok = true; /* Foreground daemon already running as this user. */
        else if (WTSQueryUserToken(id, token) && azvpn_token_matches(*token, expected))
            ok = ImpersonateLoggedOnUser(*token) != 0;
    }
    if (current)
        CloseHandle(current);
    LocalFree(expected);
    return ok;
}

static void
azvpn_leave_user(HANDLE token)
{
    if (token && !RevertToSelf())
        msg(M_FATAL | M_ERRNO, "Could not leave certificate owner's context");
}

static bool
azvpn_client_usage(PCCERT_CONTEXT cert)
{
    DWORD size = 0;
    if (!CertGetEnhancedKeyUsage(cert, 0, NULL, &size))
        return false;
    PCERT_ENHKEY_USAGE usage = malloc(size);
    if (!usage)
        return false;
    bool ok = false;
    if (CertGetEnhancedKeyUsage(cert, 0, usage, &size))
    {
        ok = usage->cUsageIdentifier == 0 && GetLastError() == CRYPT_E_NOT_FOUND;
        for (DWORD i = 0; i < usage->cUsageIdentifier; ++i)
            ok |= !strcmp(usage->rgpszUsageIdentifier[i], szOID_PKIX_KP_CLIENT_AUTH)
                  || !strcmp(usage->rgpszUsageIdentifier[i], szOID_ANY_ENHANCED_KEY_USAGE);
    }
    free(usage);
    return ok;
}

static X509_NAME *
azvpn_parse_issuer(const wchar_t *dn, DWORD order)
{
    DWORD size = 0;
    DWORD flags = CERT_X500_NAME_STR | order;
    if (!CertStrToNameW(X509_ASN_ENCODING, dn, flags, NULL, NULL, &size, NULL))
        return NULL;
    BYTE *encoded = malloc(size);
    X509_NAME *name = NULL;
    if (encoded && CertStrToNameW(X509_ASN_ENCODING, dn, flags, NULL, encoded, &size, NULL))
    {
        const BYTE *der = encoded;
        name = d2i_X509_NAME(NULL, &der, size);
    }
    free(encoded);
    return name;
}

static bool
azvpn_chain_matches(PCCERT_CHAIN_CONTEXT chain, const X509_NAME *issuer, const X509_NAME *reverse)
{
    if (!issuer)
        return true;
    PCERT_SIMPLE_CHAIN path = chain->rgpChain[0];
    for (DWORD i = 0; i < path->cElement; ++i)
    {
        CERT_NAME_BLOB encoded = path->rgpElement[i]->pCertContext->pCertInfo->Issuer;
        const BYTE *der = encoded.pbData;
        X509_NAME *name = d2i_X509_NAME(NULL, &der, encoded.cbData);
        bool match = name && (X509_NAME_cmp(name, issuer) == 0
                              || (reverse && X509_NAME_cmp(name, reverse) == 0));
        X509_NAME_free(name);
        if (match)
            return true;
    }
    return false;
}

static bool
azvpn_is_leaf(PCCERT_CONTEXT cert)
{
    const BYTE *der = cert->pbCertEncoded;
    X509 *leaf = d2i_X509(NULL, &der, cert->cbCertEncoded);
    bool ok = leaf && X509_check_ca(leaf) == 0 && X509_check_purpose(leaf, X509_PURPOSE_SSL_CLIENT, 0) == 1;
    X509_free(leaf);
    return ok;
}

/* Choose a single currently valid client identity, using the exact leaf hash
 * and/or a distinguished issuer name along its chain. Carry intermediates
 * into TLS. A second eligible key requires a more specific profile. */
static PCCERT_CONTEXT
azvpn_find_identity(HCERTSTORE store, SSL_CTX *ssl)
{
    const char *thumb = getenv("AZVPN_CERT_THUMBPRINT");
    const wchar_t *dn = _wgetenv(L"AZVPN_CERT_ISSUER");
    BYTE expected[20];
    if (thumb && parse_hexstring(thumb, expected, sizeof(expected)) != sizeof(expected))
        return NULL;
    X509_NAME *issuer = NULL, *reverse = NULL;
    if (dn && *dn)
    {
        issuer = azvpn_parse_issuer(dn, 0);
        if (!issuer)
        {
            msg(M_NONFATAL, "Invalid client certificate issuer distinguished name");
            return NULL;
        }
        reverse = azvpn_parse_issuer(dn, CERT_NAME_STR_REVERSE_FLAG);
    }
    PCCERT_CHAIN_CONTEXT selected = NULL;
    PCCERT_CONTEXT cert = NULL;
    while ((cert = CertEnumCertificatesInStore(store, cert)))
    {
        DWORD key_info = 0;
        BYTE hash[20];
        DWORD len = sizeof(hash);
        if (CertVerifyTimeValidity(NULL, cert->pCertInfo)
            || !CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &key_info)
            || !azvpn_client_usage(cert) || !azvpn_is_leaf(cert)
            || (thumb && (!CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, hash, &len)
                          || len != sizeof(expected) || memcmp(hash, expected, sizeof(hash)))))
            continue;
        CERT_CHAIN_PARA params = {.cbSize = sizeof(params)};
        PCCERT_CHAIN_CONTEXT chain = NULL;
        if (!CertGetCertificateChain(NULL, cert, NULL, store, &params,
                                     CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, NULL, &chain))
            continue;
        if (!azvpn_chain_matches(chain, issuer, reverse))
        {
            CertFreeCertificateChain(chain);
            continue;
        }
        if (selected)
        {
            msg(M_NONFATAL, "Multiple eligible client certificates; specify the leaf thumbprint");
            CertFreeCertificateChain(chain);
            CertFreeCertificateChain(selected);
            selected = NULL;
            CertFreeCertificateContext(cert);
            break;
        }
        selected = chain;
    }
    X509_NAME_free(issuer);
    X509_NAME_free(reverse);
    if (!selected)
        return NULL;
    PCERT_SIMPLE_CHAIN path = selected->rgpChain[0];
    PCCERT_CONTEXT leaf = CertDuplicateCertificateContext(path->rgpElement[0]->pCertContext);
    for (DWORD i = 1; i < path->cElement; ++i)
    {
        PCCERT_CONTEXT ca = path->rgpElement[i]->pCertContext;
        if (CertCompareCertificateName(X509_ASN_ENCODING, &ca->pCertInfo->Subject, &ca->pCertInfo->Issuer))
            continue;
        const unsigned char *der = ca->pbCertEncoded;
        X509 *x = d2i_X509(NULL, &der, ca->cbCertEncoded);
        if (!x || !SSL_CTX_add_extra_chain_cert(ssl, x))
        {
            X509_free(x);
            CertFreeCertificateContext(leaf);
            leaf = NULL;
            break;
        }
    }
    CertFreeCertificateChain(selected);
    return leaf;
}

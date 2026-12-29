// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's Chip.kt. The certificates are Droidmony's own and say so in every name.
#include "chip.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "util.h"

namespace hosnext {

namespace {

constexpr const char* kWho = "msh software attestation (not a Huawei device)";

EVP_PKEY* rsa() {
    EVP_PKEY* out = EVP_PKEY_new();
    RSA* r = RSA_new();
    BIGNUM* e = BN_new();
    BN_set_word(e, RSA_F4);
    if (!RSA_generate_key_ex(r, 2048, e, nullptr) || !EVP_PKEY_assign_RSA(out, r))
        die("cannot make a key");
    BN_free(e);
    return out;
}

EVP_PKEY* ec(int curve) {
    EVP_PKEY* out = EVP_PKEY_new();
    EC_KEY* k = EC_KEY_new_by_curve_name(curve);
    EC_KEY_set_asn1_flag(k, OPENSSL_EC_NAMED_CURVE);
    if (!EC_KEY_generate_key(k) || !EVP_PKEY_assign_EC_KEY(out, k)) die("cannot make a key");
    return out;
}

void name(X509_NAME* n, const char* cn) {
    auto add = [n](const char* field, const char* value) {
        X509_NAME_add_entry_by_txt(n, field, MBSTRING_UTF8,
                                   reinterpret_cast<const unsigned char*>(value), -1, -1, 0);
    };
    add("O", kWho);
    add("CN", cn);
}

// The encoders take const or not, as the library's version has it.
template <class F, class T>
std::string der(F encode, T* value) {
    unsigned char* p = nullptr;
    const int n = encode(value, &p);
    if (n <= 0) die("cannot write a key");
    std::string out(reinterpret_cast<char*>(p), static_cast<size_t>(n));
    OPENSSL_free(p);
    return out;
}

// A certificate for `key`, signed by `by`; issuerCert is null for a root.
X509* certificate(const char* cn, EVP_PKEY* key, X509* issuerCert, EVP_PKEY* by, int days) {
    X509* x = X509_new();
    X509_set_version(x, 2);
    BIGNUM* serial = BN_new();
    BN_rand(serial, 119, 0, 0);
    BN_to_ASN1_INTEGER(serial, X509_get_serialNumber(x));
    BN_free(serial);
    X509_gmtime_adj(X509_getm_notBefore(x), -60);
    X509_gmtime_adj(X509_getm_notAfter(x), days * 86400L);
    name(const_cast<X509_NAME*>(X509_get_subject_name(x)), cn);
    X509* issuer = issuerCert ? issuerCert : x;
    X509_set_issuer_name(x, X509_get_subject_name(issuer));
    X509_set_pubkey(x, key);
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, issuer, x, nullptr, nullptr, 0);
    auto extend = [&](int nid, const char* value) {
        X509_EXTENSION* e = X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char*>(value));
        if (!e || !X509_add_ext(x, e, -1)) die("cannot make a certificate");
        X509_EXTENSION_free(e);
    };
    extend(NID_basic_constraints, "critical,CA:TRUE");
    extend(NID_key_usage, "critical,keyCertSign,cRLSign");
    extend(NID_subject_key_identifier, "hash");
    if (issuerCert) extend(NID_authority_key_identifier, "keyid");
    const bool big = EVP_PKEY_id(by) == EVP_PKEY_EC && EVP_PKEY_bits(by) > 256;
    if (!X509_sign(x, by, big ? EVP_sha384() : EVP_sha256())) die("cannot sign a certificate");
    return x;
}

}  // namespace

void provision(const std::string& dir) {
    if (isDir(dir) || there(dir)) die(dir + " exists");
    const std::string t = dir + ".new", h = t + "/huks";
    wipe(t);
    for (const char* d : {"huks", "user_auth", "pin_auth"}) makeDirs(t + "/" + d);
    std::string secret(32, 0), token(64, 0);
    RAND_bytes(reinterpret_cast<unsigned char*>(secret.data()), 32);
    RAND_bytes(reinterpret_cast<unsigned char*>(token.data()), 64);
    putFile(h + "/root", secret, false);
    putFile(h + "/token", token, false);
    putFile(t + "/user_auth/token", token, false);

    EVP_PKEY *root = rsa(), *ca = rsa(), *device = rsa();
    EVP_PKEY *aroot = ec(NID_secp384r1), *aca = ec(NID_X9_62_prime256v1), *adev = ec(NID_X9_62_prime256v1);
    auto write = [&](const char* file, X509* x) { putFile(h + "/" + file, der([](X509* v, unsigned char** p) { return i2d_X509(v, p); }, x), false); };
    X509* r = certificate("msh Attestation Root", root, nullptr, root, 7300);
    X509* c = certificate("msh Attestation CA", ca, r, root, 7200);
    X509* dev = certificate("msh Software Device", device, c, ca, 7200);
    X509* ar = certificate("msh ECC Attestation Root", aroot, nullptr, aroot, 7300);
    X509* ac = certificate("msh ECC Anonymous Attestation CA", aca, ar, aroot, 7200);
    X509* ad = certificate("msh Attestation Service", adev, ac, aca, 7200);
    write("root.der", r);
    write("ca.der", c);
    write("device.der", dev);
    write("anon_root.der", ar);
    write("anon_ca.der", ac);
    write("anon_dev.der", ad);
    // The private keys in the old forms (PKCS#1, SEC1): the chip's software reads those. The ones
    // of the certifying steps are thrown away.
    RSA* dk = EVP_PKEY_get1_RSA(device);
    putFile(h + "/device.key", der([](RSA* v, unsigned char** p) { return i2d_RSAPrivateKey(v, p); }, dk), false);
    for (auto [file, key] : {std::pair{"anon_ca.key", aca}, std::pair{"anon_dev.key", adev}}) {
        EC_KEY* k = EVP_PKEY_get1_EC_KEY(key);
        putFile(h + "/" + file, der([](EC_KEY* v, unsigned char** p) { return i2d_ECPrivateKey(v, p); }, k), false);
        EC_KEY_free(k);
    }
    RSA_free(dk);
    for (X509* x : {r, c, dev, ar, ac, ad}) X509_free(x);
    for (EVP_PKEY* k : {root, ca, device, aroot, aca, adev}) EVP_PKEY_free(k);
    moveFile(t, dir);
}

}  // namespace hosnext

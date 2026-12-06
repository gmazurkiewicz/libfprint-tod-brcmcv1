/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Broadcom ControlVault 1 host protocol, see cvproto.h.
 *
 * Every frame received from USB is untrusted input: this code runs inside
 * fprintd (root), and a malicious USB device can claim the reader's VID/PID
 * and complete the handshake itself (the chip is not authenticated). All
 * length fields are therefore checked in gsize arithmetic before use.
 */
#include "cvproto.h"

#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#define EP_OUT 0x01
#define EP_IN  0x81
#define EP_INT 0x85

#define HDR_LEN        0x2c
#define FLAG_SECURE    0x0001
#define FLAG_CALLBACK  0x0002
#define FLAG_ALWAYS    0x0040

#define CMD_CALLBACK_REPLY 0x01
#define CMD_OPEN           0x02
#define CMD_CLOSE          0x04
#define CMD_SS_GET_PUBKEY  0x23
#define CMD_SS_FINISH      0x24
#define CMD_FP_CAPTURE_WBF 0x5c

#define FIR_MAX      0x18080
#define RX_MAX       0x19000   /* largest frame accepted from the chip */
#define IO_TIMEOUT   5000
#define USB_IFACE    0

#define PUBKEY_LEN    0x13c    /* modulus (0x100) ... nonce_cv @0x128 (20 B) */
#define PUBKEY_NONCE  0x128

/* Header layout (little endian):
 * 0x00 u32 type=1, 0x04 u32 total len, 0x08 u16 cmd, 0x0a u16 flags,
 * 0x0c u32 version=1, 0x10 u32 session, 0x14 u32 status, 0x18 iv[16],
 * 0x28 u32 param blob length, 0x2c params... */

/* memcpy-based accessors: frame buffers carry no alignment guarantee. */
static inline guint32
rd32 (const guint8 *p)
{
  guint32 v;

  memcpy (&v, p, sizeof (v));
  return GUINT32_FROM_LE (v);
}

static inline guint16
rd16 (const guint8 *p)
{
  guint16 v;

  memcpy (&v, p, sizeof (v));
  return GUINT16_FROM_LE (v);
}

static inline void
wr32 (guint8 *p, guint32 v)
{
  v = GUINT32_TO_LE (v);
  memcpy (p, &v, sizeof (v));
}

static inline void
wr16 (guint8 *p, guint16 v)
{
  v = GUINT16_TO_LE (v);
  memcpy (p, &v, sizeof (v));
}

/* Frames may hold decrypted biometric data: wipe before freeing. */
typedef GByteArray CvFrame;

static void
cv_frame_free (CvFrame *f)
{
  if (!f)
    return;
  OPENSSL_cleanse (f->data, f->len);
  g_byte_array_unref (f);
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC (CvFrame, cv_frame_free)

void
cv_fir_free (guint8 *fir, gsize fir_len)
{
  if (!fir)
    return;
  OPENSSL_cleanse (fir, fir_len);
  g_free (fir);
}

static gboolean
random_bytes (guint8 *buf, int len, GError **error)
{
  if (RAND_bytes (buf, len) != 1)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "OpenSSL random number generator failed");
      return FALSE;
    }
  return TRUE;
}

static void
put_hdr (guint8 *b, guint32 len, guint16 cmd, guint16 flags,
         guint32 session, const guint8 *iv, guint32 plen)
{
  wr32 (b + 0x00, 1);
  wr32 (b + 0x04, len);
  wr16 (b + 0x08, cmd);
  wr16 (b + 0x0a, flags);
  wr32 (b + 0x0c, 1);
  wr32 (b + 0x10, session);
  wr32 (b + 0x14, 0);
  if (iv)
    memcpy (b + 0x18, iv, 16);
  else
    memset (b + 0x18, 0, 16);
  wr32 (b + 0x28, plen);
}

/* ------------------------------------------------------------ params */

static void
param_u32 (GByteArray *a, guint32 v)
{
  guint8 b[12];

  wr32 (b, 0);
  wr32 (b + 4, 4);
  wr32 (b + 8, v);
  g_byte_array_append (a, b, 12);
}

static void
param_buf (GByteArray *a, guint32 type, const guint8 *data, guint32 len)
{
  guint8 b[8];
  static const guint8 zero[4] = { 0 };

  wr32 (b, type);
  wr32 (b + 4, len);
  g_byte_array_append (a, b, 8);
  if (len)
    g_byte_array_append (a, data, len);
  if (len % 4)
    g_byte_array_append (a, zero, 4 - len % 4);
}

static void
param_out (GByteArray *a, guint32 len)
{
  guint8 b[8];

  wr32 (b, 3);
  wr32 (b + 4, len);
  g_byte_array_append (a, b, 8);
}

/* Returns pointer/len of the n-th parameter's data in a blob. */
static gboolean
param_get (const guint8 *blob, gsize blen, guint n,
           const guint8 **data, guint32 *len)
{
  gsize off = 0;

  for (guint i = 0; blen - off >= 8; i++)
    {
      guint32 t = rd32 (blob + off);
      guint32 l = rd32 (blob + off + 4);
      gsize padded;

      off += 8;
      if (t > 3 || l > blen - off)
        return FALSE;
      if (i == n)
        {
          *data = blob + off;
          *len = l;
          return TRUE;
        }
      padded = (gsize) l + ((4 - l % 4) % 4);
      if (padded >= blen - off)
        return FALSE;
      off += padded;
    }
  return FALSE;
}

/* ------------------------------------------------------------ crypto */

/* HMAC-SHA1(key, header || params || u32 counter), key = SHA1(constant). */
static gboolean
cv_hmac (CvCtx *ctx, const guint8 *hdr, const guint8 *params, gsize plen,
         guint8 out[20])
{
  static const char blob[] = "CV secure session blob";  /* incl. NUL: 23 bytes */
  guint8 key[20], ctr[4];
  EVP_MAC *mac = EVP_MAC_fetch (NULL, "HMAC", NULL);
  EVP_MAC_CTX *m = mac ? EVP_MAC_CTX_new (mac) : NULL;
  OSSL_PARAM p[] = {
    OSSL_PARAM_construct_utf8_string (OSSL_MAC_PARAM_DIGEST, (char *) "SHA1", 0),
    OSSL_PARAM_construct_end (),
  };
  size_t olen = 0;
  gboolean ok;

  wr32 (ctr, ctx->counter);
  ok = m &&
       EVP_Digest (blob, sizeof (blob), key, NULL, EVP_sha1 (), NULL) &&
       EVP_MAC_init (m, key, sizeof (key), p) &&
       EVP_MAC_update (m, hdr, HDR_LEN) &&
       EVP_MAC_update (m, params, plen) &&
       EVP_MAC_update (m, ctr, sizeof (ctr)) &&
       EVP_MAC_final (m, out, &olen, 20) &&
       olen == 20;
  EVP_MAC_CTX_free (m);
  EVP_MAC_free (mac);
  return ok;
}

static gboolean
aes_cbc (const guint8 *key, const guint8 *iv, gboolean enc,
         const guint8 *in, gsize len, guint8 *out)
{
  EVP_CIPHER_CTX *c;
  int l1 = 0, l2 = 0;
  gboolean ok;

  if (len > G_MAXINT)
    return FALSE;
  c = EVP_CIPHER_CTX_new ();
  ok = c &&
       EVP_CipherInit_ex (c, EVP_aes_128_cbc (), NULL, key, iv, enc) &&
       EVP_CIPHER_CTX_set_padding (c, 0) &&
       EVP_CipherUpdate (c, out, &l1, in, (int) len) &&
       EVP_CipherFinal_ex (c, out + l1, &l2);
  EVP_CIPHER_CTX_free (c);
  return ok && (gsize) (l1 + l2) == len;
}

/* Builds an encrypted command into a new GByteArray. */
static GByteArray *
encrypt_cmd (CvCtx *ctx, guint16 cmd, guint16 flags, guint32 session,
             const guint8 *params, guint32 plen, GError **error)
{
  guint8 iv[16];
  gsize mac_len = (gsize) plen + 20;
  gsize body = mac_len + ((16 - mac_len % 16) % 16) + 16;
  GByteArray *out;
  guint8 *pt;
  guint8 hdr[HDR_LEN];
  gboolean ok;

  if (HDR_LEN + body > RX_MAX)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                   "ControlVault command too large");
      return NULL;
    }
  if (!random_bytes (iv, sizeof (iv), error))
    return NULL;
  put_hdr (hdr, HDR_LEN + body, cmd, flags | FLAG_SECURE, session, iv, plen);

  pt = g_malloc0 (body);
  memcpy (pt, params, plen);
  out = g_byte_array_sized_new (HDR_LEN + body);
  g_byte_array_set_size (out, HDR_LEN + body);
  memcpy (out->data, hdr, HDR_LEN);

  ok = cv_hmac (ctx, hdr, params, plen, pt + plen);
  memset (pt + body - 16, 16, 16);   /* PKCS#7 block after zero padding */
  ok = ok && aes_cbc (ctx->aes_key, iv, TRUE, pt, body, out->data + HDR_LEN);

  OPENSSL_cleanse (pt, body);
  g_free (pt);
  if (!ok)
    {
      g_byte_array_unref (out);
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "ControlVault command encryption failed");
      return NULL;
    }
  return out;
}

/* Decrypts a secure response in place; returns params pointer/len. */
static gboolean
decrypt_resp (CvCtx *ctx, guint8 *resp, gsize rlen,
              const guint8 **params, guint32 *plen, GError **error)
{
  gsize tlen, body = 0, len;
  guint8 *pt = NULL;
  guint8 mac[20];
  guint pad;
  gboolean ok = FALSE;

  if (rlen < HDR_LEN)
    goto bad;
  tlen = rd32 (resp + 4);
  len = rd32 (resp + 0x28);
  if (tlen > rlen || tlen < HDR_LEN + 16 || (tlen - HDR_LEN) % 16)
    goto bad;
  body = tlen - HDR_LEN;

  pt = g_malloc (body);
  if (!aes_cbc (ctx->aes_key, resp + 0x18, FALSE, resp + HDR_LEN, body, pt))
    goto bad;

  pad = pt[body - 1];
  /* body >= 16 >= pad, and len is compared without any addition that
   * could wrap around. */
  if (pad == 0 || pad > 16 || body - pad < 20 || len > body - pad - 20)
    goto bad;

  if (!cv_hmac (ctx, resp, pt, len, mac))
    goto bad;
  if (CRYPTO_memcmp (mac, pt + len, 20) != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "ControlVault response HMAC mismatch");
      goto out;
    }

  memcpy (resp + HDR_LEN, pt, len);
  *params = resp + HDR_LEN;
  *plen = len;
  ok = TRUE;
  goto out;

bad:
  g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
               "Malformed encrypted ControlVault response");
out:
  if (pt)
    {
      OPENSSL_cleanse (pt, body);
      g_free (pt);
    }
  return ok;
}

/* ------------------------------------------------------------ transport */

static gboolean
usb_write (CvCtx *ctx, const guint8 *data, gsize len, GError **error)
{
  gsize done = 0;

  if (!g_usb_device_bulk_transfer (ctx->usb, EP_OUT, (guint8 *) data, len,
                                   &done, IO_TIMEOUT, NULL, error))
    return FALSE;
  if (done != len)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED, "Short USB write");
      return FALSE;
    }
  return TRUE;
}

static GByteArray *
usb_read_frame (CvCtx *ctx, GError **error)
{
  guint8 ibuf[16];
  gsize done = 0;
  GByteArray *a = g_byte_array_new ();
  g_autofree guint8 *buf = g_malloc (RX_MAX);

  if (!g_usb_device_interrupt_transfer (ctx->usb, EP_INT, ibuf, sizeof (ibuf),
                                        &done, IO_TIMEOUT, NULL, error))
    goto fail;

  for (;;)
    {
      done = 0;
      if (!g_usb_device_bulk_transfer (ctx->usb, EP_IN, buf, RX_MAX, &done,
                                       IO_TIMEOUT, NULL, error))
        goto fail;
      if (done > RX_MAX - a->len)
        {
          g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                       "ControlVault frame too large");
          goto fail;
        }
      g_byte_array_append (a, buf, done);
      if (a->len >= 8)
        {
          guint32 want = rd32 (a->data + 4);

          if (want < HDR_LEN || want > RX_MAX)
            {
              g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                           "Invalid ControlVault frame length %u", want);
              goto fail;
            }
          if (a->len >= want)
            break;
        }
      if (done == 0)
        {
          g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED, "Empty USB read");
          goto fail;
        }
    }
  return a;

fail:
  cv_frame_free (a);
  return NULL;
}

/* Sends a command and pumps prompt frames until the final result. */
static GByteArray *
transact (CvCtx *ctx, const guint8 *req, gsize len,
          CvPromptFunc prompt_cb, gpointer user_data, GError **error)
{
  if (!usb_write (ctx, req, len, error))
    return NULL;

  for (;;)
    {
      GByteArray *f = usb_read_frame (ctx, error);
      guint kind;
      guint32 status, verdict;

      if (!f)
        return NULL;

      kind = (rd16 (f->data + 0x0a) >> 7) & 3;
      if (kind == 2)
        return f;

      status = rd32 (f->data + 0x14);
      if (kind == 0 && status == 0x50)
        return f;

      verdict = status;
      if (kind == 1)
        verdict = prompt_cb ? prompt_cb (status, user_data) : 0;

      g_debug ("cv: prompt kind=%u status=0x%x -> 0x%x", kind, status, verdict);
      wr16 (f->data + 0x08, CMD_CALLBACK_REPLY);
      wr32 (f->data + 0x14, verdict);
      if (!usb_write (ctx, f->data, f->len, error))
        {
          cv_frame_free (f);
          return NULL;
        }
      cv_frame_free (f);
    }
}

/* Encrypted API call. On success returns the response frame with the
 * decrypted params at offset HDR_LEN and fills *status.
 *
 * Parameters are only returned from authenticated (encrypted + HMAC)
 * responses. A response without FLAG_SECURE carries a status only; any
 * parameter data in it is ignored, so a forged plaintext frame can never
 * supply an image or a session handle. */
static GByteArray *
cv_call (CvCtx *ctx, guint16 cmd, GByteArray *params, guint32 session,
         CvPromptFunc prompt_cb, gpointer user_data,
         guint32 *status, const guint8 **out, guint32 *out_len, GError **error)
{
  g_autoptr(GByteArray) req = NULL;
  GByteArray *resp;
  guint16 flags = FLAG_ALWAYS | (prompt_cb ? FLAG_CALLBACK : 0);

  req = encrypt_cmd (ctx, cmd, flags, session, params->data, params->len, error);
  if (!req)
    return NULL;
  resp = transact (ctx, req->data, req->len, prompt_cb, user_data, error);
  if (!resp)
    return NULL;

  *status = rd32 (resp->data + 0x14);
  *out = resp->data + HDR_LEN;
  *out_len = 0;
  if ((rd16 (resp->data + 0x0a) & FLAG_SECURE) && rd32 (resp->data + 4) > HDR_LEN)
    {
      if (!decrypt_resp (ctx, resp->data, resp->len, out, out_len, error))
        {
          cv_frame_free (resp);
          return NULL;
        }
    }
  else if (rd32 (resp->data + 0x28) != 0)
    {
      g_debug ("cv: ignoring parameters of unauthenticated response to 0x%x", cmd);
    }
  ctx->counter++;
  return resp;
}

/* ------------------------------------------------------------ session */

static gboolean
rsa_encrypt_le (const guint8 *mod_le, const guint8 *in, gsize in_len,
                guint8 out_le[256])
{
  guint8 mod_be[256], ct[256];
  OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new ();
  OSSL_PARAM *params = NULL;
  EVP_PKEY_CTX *pctx = NULL, *ectx = NULL;
  EVP_PKEY *pkey = NULL;
  BIGNUM *n = NULL, *e = NULL;
  size_t ct_len = sizeof (ct);
  gboolean ok = FALSE;

  for (int i = 0; i < 256; i++)
    mod_be[i] = mod_le[255 - i];
  n = BN_bin2bn (mod_be, 256, NULL);
  e = BN_new ();

  if (!bld || !n || !e || !BN_set_word (e, 65537) ||
      !OSSL_PARAM_BLD_push_BN (bld, OSSL_PKEY_PARAM_RSA_N, n) ||
      !OSSL_PARAM_BLD_push_BN (bld, OSSL_PKEY_PARAM_RSA_E, e) ||
      !(params = OSSL_PARAM_BLD_to_param (bld)))
    goto out;

  pctx = EVP_PKEY_CTX_new_from_name (NULL, "RSA", NULL);
  if (!pctx || EVP_PKEY_fromdata_init (pctx) <= 0 ||
      EVP_PKEY_fromdata (pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0)
    goto out;

  ectx = EVP_PKEY_CTX_new_from_pkey (NULL, pkey, NULL);
  if (!ectx || EVP_PKEY_encrypt_init (ectx) <= 0 ||
      EVP_PKEY_CTX_set_rsa_padding (ectx, RSA_PKCS1_PADDING) <= 0 ||
      EVP_PKEY_encrypt (ectx, ct, &ct_len, in, in_len) <= 0 || ct_len != 256)
    goto out;

  for (int i = 0; i < 256; i++)
    out_le[i] = ct[255 - i];   /* little-endian byte order */
  ok = TRUE;

out:
  EVP_PKEY_CTX_free (ectx);
  EVP_PKEY_CTX_free (pctx);
  EVP_PKEY_free (pkey);
  OSSL_PARAM_free (params);
  OSSL_PARAM_BLD_free (bld);
  BN_free (n);
  BN_free (e);
  return ok;
}

static void
clear_keys (CvCtx *ctx)
{
  OPENSSL_cleanse (ctx->aes_key, sizeof (ctx->aes_key));
  ctx->have_key = FALSE;
}

static gboolean
setup_secure_session (CvCtx *ctx, GError **error)
{
  guint8 req[HDR_LEN + 0x100];
  guint8 n1[20], n2[20], kin[40], dig[20];
  g_autoptr(CvFrame) r1 = NULL;
  g_autoptr(CvFrame) r2 = NULL;
  gsize plen;
  gboolean ok = FALSE;

  /* Step 1: request the chip's RSA public key (mode 0 = RSA). */
  if (!random_bytes (n1, sizeof (n1), error))
    return FALSE;
  put_hdr (req, HDR_LEN + 0x18, CMD_SS_GET_PUBKEY, 0x41, 0, NULL, 0x18);
  memcpy (req + HDR_LEN, n1, 20);
  wr32 (req + HDR_LEN + 20, 0);
  if (!(r1 = transact (ctx, req, HDR_LEN + 0x18, NULL, NULL, error)))
    return FALSE;

  /* usb_read_frame guarantees r1->len >= HDR_LEN. */
  plen = rd32 (r1->data + 0x28);
  if (rd32 (r1->data + 0x14) != 0 || plen < PUBKEY_LEN || plen > r1->len - HDR_LEN)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "ControlVault refused public key request (0x%x)",
                   rd32 (r1->data + 0x14));
      return FALSE;
    }

  /* Step 2: AES key = SHA1(nonce_cv || nonce_h2)[0:16];
   * send nonce_h2 encrypted with the chip's RSA key. */
  if (!random_bytes (n2, sizeof (n2), error))
    goto out;
  memcpy (kin, r1->data + HDR_LEN + PUBKEY_NONCE, 20);
  memcpy (kin + 20, n2, 20);
  if (!EVP_Digest (kin, sizeof (kin), dig, NULL, EVP_sha1 (), NULL))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED, "SHA-1 failed");
      goto out;
    }
  memcpy (ctx->aes_key, dig, 16);

  put_hdr (req, HDR_LEN + 0x100, CMD_SS_FINISH, 0x41,
           rd32 (r1->data + 0x10), NULL, 0x100);
  if (!rsa_encrypt_le (r1->data + HDR_LEN, n2, sizeof (n2), req + HDR_LEN))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED, "RSA encryption failed");
      goto out;
    }
  if (!(r2 = transact (ctx, req, sizeof (req), NULL, NULL, error)))
    goto out;
  if (rd32 (r2->data + 0x14) != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "ControlVault secure session failed (0x%x)",
                   rd32 (r2->data + 0x14));
      goto out;
    }

  ctx->ss_handle = rd32 (r2->data + 0x10);
  ctx->have_key = TRUE;
  ok = TRUE;

out:
  OPENSSL_cleanse (n2, sizeof (n2));
  OPENSSL_cleanse (kin, sizeof (kin));
  OPENSSL_cleanse (dig, sizeof (dig));
  if (!ok)
    clear_keys (ctx);
  return ok;
}

gboolean
cv_open_session (CvCtx *ctx, guint32 options, GError **error)
{
  static const guint8 app_id[10] = { 0, 0, 0, 0x0b, 0, 0, 0, 0, 0, 0 };
  static const guint8 user_id[11] = { 0 };
  g_autoptr(GByteArray) p = g_byte_array_new ();
  g_autoptr(CvFrame) r = NULL;
  const guint8 *out, *h;
  guint32 out_len, hl, status;

  if (!setup_secure_session (ctx, error))
    return FALSE;

  ctx->counter = 0;
  param_u32 (p, options);
  param_buf (p, 1, app_id, sizeof (app_id));
  param_buf (p, 1, user_id, sizeof (user_id));
  param_buf (p, 1, NULL, 0);
  param_out (p, 4);

  r = cv_call (ctx, CMD_OPEN, p, ctx->ss_handle, NULL, NULL,
               &status, &out, &out_len, error);
  if (!r)
    {
      clear_keys (ctx);
      return FALSE;
    }
  if (status != 0 || !param_get (out, out_len, 0, &h, &hl) || hl < 4)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "cv_open failed (0x%x)", status);
      clear_keys (ctx);
      return FALSE;
    }
  ctx->session = rd32 (h);
  return TRUE;
}

gboolean
cv_close_session (CvCtx *ctx, GError **error)
{
  g_autoptr(GByteArray) p = g_byte_array_new ();
  g_autoptr(CvFrame) r = NULL;
  const guint8 *out;
  guint32 out_len, status;

  if (!ctx->session)
    {
      clear_keys (ctx);
      return TRUE;
    }
  param_u32 (p, ctx->session);
  r = cv_call (ctx, CMD_CLOSE, p, ctx->session, NULL, NULL,
               &status, &out, &out_len, error);
  ctx->session = 0;
  clear_keys (ctx);
  return r != NULL;
}

gboolean
cv_capture (CvCtx *ctx, CvPromptFunc prompt_cb, gpointer user_data,
            guint32 *cv_status, guint8 **fir, gsize *fir_len, GError **error)
{
  static const guint8 mode = 1;
  g_autoptr(GByteArray) p = g_byte_array_new ();
  g_autoptr(CvFrame) r = NULL;
  const guint8 *out, *img;
  guint32 out_len, il;

  *fir = NULL;
  *fir_len = 0;

  param_u32 (p, ctx->session);
  param_buf (p, 0, &mode, 1);
  param_buf (p, 2, NULL, 0);
  param_buf (p, 2, NULL, 0);
  param_out (p, FIR_MAX);

  r = cv_call (ctx, CMD_FP_CAPTURE_WBF, p, ctx->session, prompt_cb, user_data,
               cv_status, &out, &out_len, error);
  if (!r)
    return FALSE;

  if (*cv_status == 0 && param_get (out, out_len, 0, &img, &il) &&
      il > 0 && il <= FIR_MAX)
    {
      *fir = g_memdup2 (img, il);
      *fir_len = il;
    }
  return TRUE;
}

const guint8 *
cv_fir_pixels (const guint8 *fir, gsize len, guint *width, guint *height)
{
  guint w, h;

  if (!fir || len < 50 || memcmp (fir, "FIR\0", 4) != 0 ||
      fir[32] != 8 || fir[33] != 0)
    return NULL;
  w = (fir[45] << 8) | fir[46];
  h = (fir[47] << 8) | fir[48];
  if (w == 0 || h == 0 || (gsize) w * h > len - 50)
    return NULL;
  *width = w;
  *height = h;
  return fir + 50;
}

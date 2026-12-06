/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Unit tests for the cvproto.c parsers, fed with malformed input of the
 * kind a malicious USB device could send. No hardware needed.
 *
 *   meson test -C build            (or with -Db_sanitize=address,undefined)
 */
#include "cvproto.c"

static void
test_param_get (void)
{
  g_autoptr(GByteArray) a = g_byte_array_new ();
  const guint8 *d;
  guint32 l;
  guint8 b[8];

  param_u32 (a, 0x1234);
  param_buf (a, 1, (const guint8 *) "abcde", 5);
  g_assert_true (param_get (a->data, a->len, 0, &d, &l));
  g_assert_cmpuint (l, ==, 4);
  g_assert_cmpuint (rd32 (d), ==, 0x1234);
  g_assert_true (param_get (a->data, a->len, 1, &d, &l));
  g_assert_cmpuint (l, ==, 5);
  g_assert_cmpmem (d, 5, "abcde", 5);
  g_assert_false (param_get (a->data, a->len, 2, &d, &l));

  /* length larger than the blob */
  g_byte_array_set_size (a, 0);
  wr32 (b, 1);
  wr32 (b + 4, 0xffffffff);
  g_byte_array_append (a, b, 8);
  g_assert_false (param_get (a->data, a->len, 0, &d, &l));

  /* bad type */
  wr32 (a->data, 7);
  wr32 (a->data + 4, 0);
  g_assert_false (param_get (a->data, a->len, 0, &d, &l));

  /* length whose padding would wrap a 32-bit value */
  g_byte_array_set_size (a, 0);
  wr32 (b, 1);
  wr32 (b + 4, 0xfffffffd);
  g_byte_array_append (a, b, 8);
  g_byte_array_set_size (a, 64);
  g_assert_false (param_get (a->data, a->len, 1, &d, &l));
}

static CvCtx *
test_ctx (void)
{
  static CvCtx ctx;

  memset (&ctx, 0, sizeof (ctx));
  for (int i = 0; i < 16; i++)
    ctx.aes_key[i] = i * 7 + 1;
  ctx.counter = 3;
  return &ctx;
}

static void
test_roundtrip (void)
{
  CvCtx *ctx = test_ctx ();
  g_autoptr(GByteArray) p = g_byte_array_new ();
  g_autoptr(GByteArray) f = NULL;
  g_autoptr(GError) error = NULL;
  const guint8 *out, *d;
  guint32 out_len, l;

  param_u32 (p, 0xdeadbeef);
  f = encrypt_cmd (ctx, 0x5c, FLAG_ALWAYS, 1, p->data, p->len, &error);
  g_assert_no_error (error);
  g_assert_nonnull (f);

  /* A frame built by encrypt_cmd has the same layout as a response. */
  {
    g_autoptr(GByteArray) copy = g_byte_array_new ();

    g_byte_array_append (copy, f->data, f->len);
    g_assert_true (decrypt_resp (ctx, copy->data, copy->len, &out, &out_len, &error));
    g_assert_no_error (error);
    g_assert_cmpuint (out_len, ==, p->len);
    g_assert_true (param_get (out, out_len, 0, &d, &l));
    g_assert_cmpuint (rd32 (d), ==, 0xdeadbeef);
  }

  /* tampered ciphertext -> rejected */
  f->data[HDR_LEN + 3] ^= 1;
  g_assert_false (decrypt_resp (ctx, f->data, f->len, &out, &out_len, &error));
  g_assert_nonnull (error);
  g_clear_error (&error);
  f->data[HDR_LEN + 3] ^= 1;

  /* wrong counter -> rejected */
  ctx->counter++;
  g_assert_false (decrypt_resp (ctx, f->data, f->len, &out, &out_len, &error));
  g_clear_error (&error);
  ctx->counter--;

  /* total length larger than the buffer */
  g_assert_false (decrypt_resp (ctx, f->data, f->len - 16, &out, &out_len, &error));
  g_clear_error (&error);

  /* buffer shorter than a header */
  g_assert_false (decrypt_resp (ctx, f->data, 8, &out, &out_len, &error));
  g_clear_error (&error);
}

/* A frame with valid padding and a param length that used to wrap
 * "len + 20" around and trigger a huge out-of-bounds HMAC read. */
static void
test_len_overflow (void)
{
  CvCtx *ctx = test_ctx ();
  guint8 frame[HDR_LEN + 32], pt[32], iv[16] = { 0 };
  g_autoptr(GError) error = NULL;
  const guint8 *out;
  guint32 out_len;

  for (guint32 len = 0xffffffec; len != 0; len++)
    {
      memset (pt, 0, sizeof (pt));
      pt[31] = 1;   /* valid one-byte padding */
      put_hdr (frame, sizeof (frame), 0x5c, FLAG_SECURE, 1, iv, len);
      g_assert_true (aes_cbc (ctx->aes_key, iv, TRUE, pt, 32, frame + HDR_LEN));
      g_assert_false (decrypt_resp (ctx, frame, sizeof (frame), &out, &out_len, &error));
      g_clear_error (&error);
    }
}

static void
test_fir (void)
{
  guint8 fir[50 + 6] = { 'F', 'I', 'R', 0 };
  guint w, h;

  fir[32] = 8;
  fir[46] = 3;   /* width 3 */
  fir[48] = 2;   /* height 2 */
  g_assert_true (cv_fir_pixels (fir, sizeof (fir), &w, &h) == fir + 50);
  g_assert_cmpuint (w, ==, 3);
  g_assert_cmpuint (h, ==, 2);

  fir[45] = 0xff;   /* width 0xff03: does not fit */
  g_assert_null (cv_fir_pixels (fir, sizeof (fir), &w, &h));
  fir[45] = 0;
  fir[33] = 1;      /* compressed: unsupported */
  g_assert_null (cv_fir_pixels (fir, sizeof (fir), &w, &h));
  g_assert_null (cv_fir_pixels (fir, 10, &w, &h));
  g_assert_null (cv_fir_pixels (NULL, 0, &w, &h));
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/cvproto/param_get", test_param_get);
  g_test_add_func ("/cvproto/roundtrip", test_roundtrip);
  g_test_add_func ("/cvproto/len_overflow", test_len_overflow);
  g_test_add_func ("/cvproto/fir", test_fir);
  return g_test_run ();
}

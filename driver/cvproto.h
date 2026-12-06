/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Broadcom ControlVault 1 (BCM5880, USB 0a5c:5801) host protocol.
 *
 * Protocol specification: docs/protocol.md.
 *
 * All functions here are blocking and must be called from a worker thread.
 */
#pragma once

#include <glib.h>
#include <gusb.h>

#define CV_VID 0x0a5c
#define CV_PID 0x5801

#define CV_STATUS_CANCELLED 0x2f

/* Prompt codes the chip reports while a capture is in progress. */
#define CV_PROMPT_SWIPE      0x40000  /* ready, swipe finger */
#define CV_PROMPT_WAITING    0x4000c  /* still waiting for a finger */
#define CV_PROMPT_PROCESSING 0x10000  /* finger seen / capture ending */

typedef struct
{
  GUsbDevice *usb;
  guint8      aes_key[16];
  guint32     counter;
  guint32     ss_handle;  /* handle from the secure-session handshake */
  guint32     session;    /* handle returned by cv_open */
  gboolean    have_key;
} CvCtx;

/* Called for every prompt frame; return 0 to continue or
 * CV_STATUS_CANCELLED to abort the running command. */
typedef guint32 (*CvPromptFunc) (guint32 prompt, gpointer user_data);

gboolean cv_open_session (CvCtx   *ctx,
                          guint32  options,
                          GError **error);

gboolean cv_close_session (CvCtx   *ctx,
                           GError **error);

/* Captures one swipe. On success fir and fir_len hold an ANSI/INCITS 381
 * finger image record (caller frees) and cv_status the chip status
 * (0 = image, CV_STATUS_CANCELLED = cancelled, other = bad swipe).
 * Free fir with cv_fir_free(). */
gboolean cv_capture (CvCtx        *ctx,
                     CvPromptFunc  prompt_cb,
                     gpointer      user_data,
                     guint32      *cv_status,
                     guint8      **fir,
                     gsize        *fir_len,
                     GError      **error);

/* Wipes (OPENSSL_cleanse) and frees a FIR record returned by cv_capture. */
void cv_fir_free (guint8 *fir,
                  gsize   fir_len);

/* Parses an ANSI-381 record; returns pointer to 8-bit pixels inside fir. */
const guint8 *cv_fir_pixels (const guint8 *fir,
                             gsize         fir_len,
                             guint        *width,
                             guint        *height);

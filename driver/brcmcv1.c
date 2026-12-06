/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * libfprint TOD driver for the Broadcom ControlVault 1 swipe sensor
 * (BCM5880 "USH", USB 0a5c:5801), found in Dell Latitude E-series laptops.
 *
 * The chip assembles the swipe itself and returns an ANSI-381 finger image,
 * so this is a plain image driver; matching is done by libfprint (bozorth3).
 *
 * Protocol work runs in a worker thread (cvproto.c is blocking); results
 * are delivered back on the device's main context through GTask.
 */
#define FP_COMPONENT "brcmcv1"

#include <drivers_api.h>
#include "cvproto.h"

#define CV_OPEN_OPTIONS 0x35

struct _FpDeviceBrcmCv1
{
  FpImageDevice parent;

  CvCtx         cv;
  gint          cancel;        /* atomic: abort running capture */
  gboolean      capturing;
  gboolean      deactivating;
  gboolean      active;
};

G_DECLARE_FINAL_TYPE (FpDeviceBrcmCv1, fpi_device_brcmcv1, FPI, DEVICE_BRCMCV1,
                      FpImageDevice);
G_DEFINE_TYPE (FpDeviceBrcmCv1, fpi_device_brcmcv1, FP_TYPE_IMAGE_DEVICE);

/* ------------------------------------------------------------ open/close */

static void
open_thread (GTask *task, gpointer source, gpointer task_data, GCancellable *c)
{
  FpDeviceBrcmCv1 *self = source;
  GError *error = NULL;

  if (!cv_open_session (&self->cv, CV_OPEN_OPTIONS, &error))
    g_task_return_error (task, error);
  else
    g_task_return_boolean (task, TRUE);
}

static void
open_done (GObject *source, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  GError *dev_error = NULL;

  if (!g_task_propagate_boolean (G_TASK (res), &error))
    {
      g_usb_device_release_interface (fpi_device_get_usb_device (FP_DEVICE (source)),
                                      0, 0, NULL);
      dev_error = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL, "%s",
                                            error->message);
    }
  fpi_image_device_open_complete (FP_IMAGE_DEVICE (source), dev_error);
}

static void
dev_open (FpImageDevice *dev)
{
  FpDeviceBrcmCv1 *self = FPI_DEVICE_BRCMCV1 (dev);
  GUsbDevice *usb = fpi_device_get_usb_device (FP_DEVICE (dev));
  GError *error = NULL;
  g_autoptr(GTask) task = NULL;

  if (!g_usb_device_claim_interface (usb, 0, 0, &error))
    {
      fpi_image_device_open_complete (dev, error);
      return;
    }

  memset (&self->cv, 0, sizeof (self->cv));
  self->cv.usb = usb;

  task = g_task_new (self, NULL, open_done, NULL);
  g_task_run_in_thread (task, open_thread);
}

static void
close_thread (GTask *task, gpointer source, gpointer task_data, GCancellable *c)
{
  FpDeviceBrcmCv1 *self = source;
  GError *error = NULL;

  if (!cv_close_session (&self->cv, &error))
    {
      g_warning ("cv_close failed: %s", error->message);
      g_clear_error (&error);
    }
  g_task_return_boolean (task, TRUE);
}

static void
close_done (GObject *source, GAsyncResult *res, gpointer user_data)
{
  GError *error = NULL;

  g_usb_device_release_interface (fpi_device_get_usb_device (FP_DEVICE (source)),
                                  0, 0, &error);
  fpi_image_device_close_complete (FP_IMAGE_DEVICE (source), error);
}

static void
dev_close (FpImageDevice *dev)
{
  g_autoptr(GTask) task = g_task_new (dev, NULL, close_done, NULL);

  g_task_run_in_thread (task, close_thread);
}

/* ------------------------------------------------------------ capture */

typedef struct
{
  guint32 status;
  guint8 *fir;
  gsize   fir_len;
} CaptureResult;

static void
capture_result_free (gpointer p)
{
  CaptureResult *r = p;

  cv_fir_free (r->fir, r->fir_len);   /* biometric data: wipe before freeing */
  g_free (r);
}

static guint32
prompt_cb (guint32 prompt, gpointer user_data)
{
  FpDeviceBrcmCv1 *self = user_data;

  if (g_atomic_int_get (&self->cancel))
    return CV_STATUS_CANCELLED;
  return 0;
}

static void
capture_thread (GTask *task, gpointer source, gpointer task_data, GCancellable *c)
{
  FpDeviceBrcmCv1 *self = source;
  CaptureResult *r = g_new0 (CaptureResult, 1);
  GError *error = NULL;

  if (!cv_capture (&self->cv, prompt_cb, self, &r->status, &r->fir, &r->fir_len, &error))
    {
      capture_result_free (r);
      g_task_return_error (task, error);
      return;
    }
  g_task_return_pointer (task, r, capture_result_free);
}

static void start_capture (FpDeviceBrcmCv1 *self);

static void
capture_done (GObject *source, GAsyncResult *res, gpointer user_data)
{
  FpDeviceBrcmCv1 *self = FPI_DEVICE_BRCMCV1 (source);
  FpImageDevice *dev = FP_IMAGE_DEVICE (source);
  GError *error = NULL;
  CaptureResult *r;
  const guint8 *px;
  guint w = 0, h = 0;

  self->capturing = FALSE;
  r = g_task_propagate_pointer (G_TASK (res), &error);

  if (self->deactivating)
    {
      g_clear_error (&error);
      if (r)
        capture_result_free (r);
      self->deactivating = FALSE;
      self->active = FALSE;
      fpi_image_device_deactivate_complete (dev, NULL);
      return;
    }

  if (error)
    {
      fpi_image_device_session_error (dev,
        fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO, "%s", error->message));
      g_error_free (error);
      return;
    }

  fp_dbg ("capture finished, chip status 0x%x, %zu bytes", r->status, r->fir_len);

  if (r->status == 0 && r->fir &&
      (px = cv_fir_pixels (r->fir, r->fir_len, &w, &h)) != NULL)
    {
      FpImage *img = fp_image_new (w, h);

      memcpy (img->data, px, (gsize) w * h);
      img->ppmm = 500.0 / 25.4;
      fpi_image_device_report_finger_status (dev, TRUE);
      fpi_image_device_image_captured (dev, img);
      fpi_image_device_report_finger_status (dev, FALSE);
    }
  else if (r->status == CV_STATUS_CANCELLED)
    {
      /* Cancelled without deactivation: just wait for the next state. */
    }
  else
    {
      /* Bad swipe (too fast, too short, ...): ask the user to retry. */
      fpi_image_device_report_finger_status (dev, TRUE);
      fpi_image_device_retry_scan (dev, FP_DEVICE_RETRY_GENERAL);
      fpi_image_device_report_finger_status (dev, FALSE);
    }
  capture_result_free (r);
}

static void
start_capture (FpDeviceBrcmCv1 *self)
{
  g_autoptr(GTask) task = NULL;

  if (self->capturing)
    return;
  self->capturing = TRUE;
  g_atomic_int_set (&self->cancel, 0);
  task = g_task_new (self, NULL, capture_done, NULL);
  g_task_run_in_thread (task, capture_thread);
}

/* ------------------------------------------------------------ activation */

static void
dev_activate (FpImageDevice *dev)
{
  FpDeviceBrcmCv1 *self = FPI_DEVICE_BRCMCV1 (dev);

  self->active = TRUE;
  self->deactivating = FALSE;
  fpi_image_device_activate_complete (dev, NULL);
}

static void
dev_change_state (FpImageDevice *dev, FpiImageDeviceState state)
{
  FpDeviceBrcmCv1 *self = FPI_DEVICE_BRCMCV1 (dev);

  if (state == FPI_IMAGE_DEVICE_STATE_AWAIT_FINGER_ON && self->active &&
      !self->deactivating)
    start_capture (self);
}

static void
dev_deactivate (FpImageDevice *dev)
{
  FpDeviceBrcmCv1 *self = FPI_DEVICE_BRCMCV1 (dev);

  if (self->capturing)
    {
      self->deactivating = TRUE;
      g_atomic_int_set (&self->cancel, 1);
      return;   /* completed in capture_done */
    }
  self->active = FALSE;
  fpi_image_device_deactivate_complete (dev, NULL);
}

/* ------------------------------------------------------------ class */

static const FpIdEntry id_table[] = {
  { .vid = CV_VID, .pid = CV_PID },
  { .vid = 0, .pid = 0, .driver_data = 0 },
};

static void
fpi_device_brcmcv1_init (FpDeviceBrcmCv1 *self)
{
}

static void
fpi_device_brcmcv1_class_init (FpDeviceBrcmCv1Class *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);
  FpImageDeviceClass *img_class = FP_IMAGE_DEVICE_CLASS (klass);

  dev_class->id = "brcmcv1";
  dev_class->full_name = "Broadcom ControlVault (BCM5880) swipe sensor";
  dev_class->type = FP_DEVICE_TYPE_USB;
  dev_class->id_table = id_table;
  dev_class->scan_type = FP_SCAN_TYPE_SWIPE;
  /* The firmware idles the sensor until a finger arrives: no thermal limit. */
  dev_class->temp_hot_seconds = -1;

  img_class->img_open = dev_open;
  img_class->img_close = dev_close;
  img_class->activate = dev_activate;
  img_class->change_state = dev_change_state;
  img_class->deactivate = dev_deactivate;

  img_class->bz3_threshold = 25;
  img_class->img_width = -1;
  img_class->img_height = -1;
}

/* TOD entry point */
G_MODULE_EXPORT GType
fpi_tod_shared_driver_get_type (void)
{
  return fpi_device_brcmcv1_get_type ();
}

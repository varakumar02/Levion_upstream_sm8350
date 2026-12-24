// SPDX-License-Identifier: GPL-2.0-only
/*
 * AOD and optical fingerprint display controls for OnePlus userspace.
 * The ioctl numbers and panel commands are from the Oplus display driver.
 */

#include <drm/drm_connector.h>
#include <drm/drm_modeset_lock.h>
#include <drm/drm_vblank.h>
#include <linux/compat.h>
#include <linux/delay.h>
#include <linux/kobject.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/msm_drm_notify.h>
#include <linux/of.h>
#include <linux/spinlock.h>
#include <linux/sysfs.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>
#include <soc/oplus/device_info.h>
#include <soc/oplus/touchpanel_event_notify.h>

#include "dsi_display.h"
#include "dsi_panel_amb670_fod.h"
#include "sde_crtc.h"

#define PANEL_IOCTL_SET_AOD		_IOW('o', 0x08, unsigned int)
#define PANEL_IOCTL_GET_AOD		_IOWR('o', 0x09, unsigned int)
#define PANEL_IOCTL_SET_HBM		_IOW('o', 0x0f, unsigned int)
#define PANEL_IOCTL_GET_HBM		_IOWR('o', 0x10, unsigned int)
#define PANEL_IOCTL_SET_DIMLAYER_HBM	_IOW('o', 0x1f, unsigned int)
#define PANEL_IOCTL_SET_FP_PRESS	_IOW('o', 0x29, unsigned int)
#define FOD_PRESS_RETRY_MS		30
#define FOD_PRESS_RETRIES		9
#define FOD_RELEASE_TIMEOUT_MS		40
#define FOD_VBLANK_TIMEOUT_MS		70

static DEFINE_MUTEX(fod_lock);
static struct dsi_display *fod_display;
static struct kobject *fod_kobj;
static bool fod_armed;
static u8 fod_dim_alpha_override;

/* Switch HBM once the matching frame is in panel memory rather than before it. */
static bool fod_enter_after_frame;
module_param(fod_enter_after_frame, bool, 0644);
static bool fod_exit_after_frame;
module_param(fod_exit_after_frame, bool, 0644);

/*
 * A press in AOD wakes the display. Wait this long for the dimmed frame before
 * lighting the panel without it. Zero lights the panel at once.
 */
static unsigned int fod_doze_wait_ms = 100;
module_param(fod_doze_wait_ms, uint, 0644);
static unsigned long fod_doze_deadline;

/*
 * Light the AMB670 with the first touch. Otherwise it is lit as soon as userspace
 * arms the session, which is already on the page before the add fingerprint screen.
 */
static bool fod_press_only = true;
module_param(fod_press_only, bool, 0644);

/* Added to the dim alpha from the panel table in 1/16 steps: positive is darker. */
static int fod_dim_trim;
module_param(fod_dim_trim, int, 0644);

/*
 * Leaving HBM at once makes dark colors glow green until the panel supply has
 * settled. Go down over this time instead, zero turns it off. The brightness and
 * the dim layer change together, so that the picture stays the same.
 */
static unsigned int fod_land_ms = 1000;
module_param(fod_land_ms, uint, 0644);
/* Start the way down slowly, the panel follows fast changes at a high DBV late. */
static bool fod_land_ease = true;
module_param(fod_land_ease, bool, 0644);
/*
 * In this DBV range the panel shows dark colors too bright and green or not at
 * all, and no table evens that out. Pass it within one frame.
 */
static unsigned int fod_land_skip[2] = { 20, 1200 };
module_param_array(fod_land_skip, uint, NULL, 0644);
/*
 * Added to dark red, green and blue codes while the panel is bright. A camera does
 * not see the tint of colors this dark, these were matched by eye.
 */
static int fod_press_trim[3] = { 1, 1, 1 };
module_param_array(fod_press_trim, int, NULL, 0644);
/* 600 nits, the panel runs in normal mode up to here. */
#define FOD_LAND_TOP_LEVEL	2749
/* A pause between frames counts as this long, so that the next one does not jump. */
#define FOD_LAND_FRAME_MS	40
static ktime_t fod_land_time;
static u32 fod_land_frames;
static u32 fod_land_passed;

static unsigned int fod_press_retries;
static void oplus_fod_retry_press(struct work_struct *work);
static void oplus_fod_release_timeout(struct work_struct *work);
static DECLARE_DELAYED_WORK(fod_press_work, oplus_fod_retry_press);
static DECLARE_DELAYED_WORK(fod_release_work, oplus_fod_release_timeout);

static int oplus_aod_set_light_mode(struct dsi_display *display, bool low_light)
{
	struct dsi_panel *panel = display->panel;
	int ret = 0, clock_ret;

	mutex_lock(&panel->panel_lock);
	WRITE_ONCE(panel->aod_low_light, low_light);
	if (!panel->panel_initialized || panel->fingerprint_hbm ||
	    atomic_read(&panel->esd_recovery_pending) ||
	    (panel->power_mode != SDE_MODE_DPMS_LP1 &&
	     panel->power_mode != SDE_MODE_DPMS_LP2))
		goto unlock;

	ret = dsi_display_clk_ctrl(display->dsi_clk_handle,
				   DSI_ALL_CLKS, DSI_CLK_ON);
	if (ret)
		goto unlock;

	ret = dsi_panel_apply_aod_light_mode(panel);
	clock_ret = dsi_display_clk_ctrl(display->dsi_clk_handle,
					 DSI_ALL_CLKS, DSI_CLK_OFF);
	if (!ret)
		ret = clock_ret;

unlock:
	mutex_unlock(&panel->panel_lock);
	return ret;
}

/* High brightness for direct sunlight. */
static int oplus_sunlight_set_hbm(struct dsi_display *display, bool enable)
{
	struct dsi_panel *panel = display->panel;
	int ret = 0, clock_ret;

	mutex_lock(&panel->panel_lock);
	if (panel->sunlight_hbm == enable)
		goto unlock;
	if (!panel->panel_initialized || panel->power_mode != SDE_MODE_DPMS_ON ||
	    atomic_read(&panel->esd_recovery_pending)) {
		ret = -EAGAIN;
		goto unlock;
	}

	/* The panel is already in HBM while a finger is on the sensor. */
	if (panel->fingerprint_hbm) {
		WRITE_ONCE(panel->sunlight_hbm, enable);
		goto unlock;
	}

	ret = dsi_display_clk_ctrl(display->dsi_clk_handle,
				   DSI_ALL_CLKS, DSI_CLK_ON);
	if (ret)
		goto unlock;

	WRITE_ONCE(panel->sunlight_hbm, enable);
	if (!enable)
		ret = dsi_display_set_backlight_locked(display,
						       panel->bl_config.bl_level);
	if (!ret)
		ret = dsi_panel_send_sunlight_hbm(panel, enable);
	if (ret)
		WRITE_ONCE(panel->sunlight_hbm, !enable);
	clock_ret = dsi_display_clk_ctrl(display->dsi_clk_handle,
					 DSI_ALL_CLKS, DSI_CLK_OFF);
	if (!ret)
		ret = clock_ret;

unlock:
	mutex_unlock(&panel->panel_lock);
	return ret;
}

/*
 * Unbind removes the sysfs files and drains their callbacks before freeing
 * the display. The callbacks must run independently of fod_lock, which
 * serializes unbind with the ioctl and registration paths.
 */
static ssize_t aod_light_mode_set_show(struct kobject *kobj,
				       struct kobj_attribute *attr, char *buf)
{
	struct dsi_display *display = READ_ONCE(fod_display);

	if (!display)
		return -ENODEV;

	return sysfs_emit(buf, "%u\n", READ_ONCE(display->panel->aod_low_light));
}

static ssize_t aod_light_mode_set_store(struct kobject *kobj,
					struct kobj_attribute *attr,
					const char *buf, size_t count)
{
	struct dsi_display *display = READ_ONCE(fod_display);
	unsigned int mode;
	int ret;

	if (!display)
		return -ENODEV;

	ret = kstrtouint(buf, 10, &mode);
	if (ret)
		return ret;
	if (mode > 1)
		return -EINVAL;

	ret = oplus_aod_set_light_mode(display, mode);
	return ret ? ret : count;
}

static struct kobj_attribute aod_light_mode_attr = __ATTR_RW(aod_light_mode_set);

static ssize_t dim_alpha_show(struct kobject *kobj,
			      struct kobj_attribute *attr, char *buf)
{
	struct dsi_display *display = READ_ONCE(fod_display);
	u32 land_dbv, dark_dbv;
	u8 alpha = 0;

	if (display && READ_ONCE(display->panel->fingerprint_hbm))
		alpha = oplus_fod_dim_alpha(display,
					    READ_ONCE(display->panel->fingerprint_hbm_aod),
					    &land_dbv, &dark_dbv);

	return sysfs_emit(buf, "%u\n", alpha);
}

static ssize_t dim_alpha_store(struct kobject *kobj,
			       struct kobj_attribute *attr,
			       const char *buf, size_t count)
{
	u8 alpha;
	int ret;

	/* The Oplus interface uses hex, with zero selecting the panel LUT. */
	ret = kstrtou8(buf, 16, &alpha);
	if (ret)
		return ret;

	WRITE_ONCE(fod_dim_alpha_override, alpha);
	return count;
}

static struct kobj_attribute fod_dim_alpha_attr = __ATTR_RW(dim_alpha);

/* Display power states as the OnePlus display driver reports them. */
enum {
	OPLUS_DISPLAY_POWER_OFF,
	OPLUS_DISPLAY_POWER_DOZE,
	OPLUS_DISPLAY_POWER_ON,
	OPLUS_DISPLAY_POWER_DOZE_SUSPEND,
};

static int oplus_power_request;

static ssize_t power_status_show(struct kobject *kobj,
				 struct kobj_attribute *attr, char *buf)
{
	struct dsi_display *display = READ_ONCE(fod_display);
	int state = OPLUS_DISPLAY_POWER_OFF;

	if (!display)
		return -ENODEV;

	if (READ_ONCE(display->panel->panel_initialized)) {
		switch (READ_ONCE(display->panel->power_mode)) {
		case SDE_MODE_DPMS_ON:
			state = OPLUS_DISPLAY_POWER_ON;
			break;
		case SDE_MODE_DPMS_LP1:
			state = OPLUS_DISPLAY_POWER_DOZE;
			break;
		case SDE_MODE_DPMS_LP2:
			state = OPLUS_DISPLAY_POWER_DOZE_SUSPEND;
			break;
		}
	}

	return sysfs_emit(buf, "kernel power :%d   request power :%d\n",
			  state, READ_ONCE(oplus_power_request));
}

static ssize_t power_status_store(struct kobject *kobj,
				  struct kobj_attribute *attr,
				  const char *buf, size_t count)
{
	int request;
	int ret;

	ret = kstrtoint(buf, 10, &request);
	if (ret)
		return ret;

	WRITE_ONCE(oplus_power_request, request);
	return count;
}

static struct kobj_attribute power_status_attr = __ATTR_RW(power_status);

/* The display composer reads it. These panels have no OSC switch commands. */
static int oplus_dynamic_osc_clock;

static ssize_t dynamic_osc_clock_show(struct kobject *kobj,
				      struct kobj_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%d\n", READ_ONCE(oplus_dynamic_osc_clock));
}

static ssize_t dynamic_osc_clock_store(struct kobject *kobj,
				       struct kobj_attribute *attr,
				       const char *buf, size_t count)
{
	int osc_clock;
	int ret;

	ret = kstrtoint(buf, 10, &osc_clock);
	if (ret)
		return ret;

	WRITE_ONCE(oplus_dynamic_osc_clock, osc_clock);
	return count;
}

static struct kobj_attribute dynamic_osc_clock_attr = __ATTR_RW(dynamic_osc_clock);

#if IS_REACHABLE(CONFIG_TOUCHPANEL_NOTIFY)
static DEFINE_SPINLOCK(fod_touch_lock);
static struct touchpanel_event fod_touch;

static ssize_t fp_state_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct touchpanel_event touch;
	unsigned long flags;

	spin_lock_irqsave(&fod_touch_lock, flags);
	touch = fod_touch;
	spin_unlock_irqrestore(&fod_touch_lock, flags);

	return sysfs_emit(buf, "%d,%d,%d\n", touch.x, touch.y, touch.touch_state);
}

static struct kobj_attribute fod_state_attr = __ATTR_RO(fp_state);

static int oplus_fod_touch_event(struct notifier_block *nb, unsigned long action, void *data)
{
	const struct touchpanel_event *touch = data;
	unsigned long flags;

	if (action != EVENT_ACTION_FOR_FINGPRINT || !touch)
		return NOTIFY_DONE;

	spin_lock_irqsave(&fod_touch_lock, flags);
	fod_touch = *touch;
	spin_unlock_irqrestore(&fod_touch_lock, flags);
	sysfs_notify(fod_kobj, NULL, fod_state_attr.attr.name);
	return NOTIFY_OK;
}

static struct notifier_block fod_touch_notifier = {
	.notifier_call = oplus_fod_touch_event,
};

static int oplus_fod_touch_register(void)
{
	int ret;

	ret = sysfs_create_file(fod_kobj, &fod_state_attr.attr);
	if (ret)
		return ret;

	ret = touchpanel_event_register_notifier(&fod_touch_notifier);
	if (ret)
		sysfs_remove_file(fod_kobj, &fod_state_attr.attr);

	return ret;
}

static void oplus_fod_touch_unregister(void)
{
	touchpanel_event_unregister_notifier(&fod_touch_notifier);
	memset(&fod_touch, 0, sizeof(fod_touch));
}
#else
static inline int oplus_fod_touch_register(void)
{
	return 0;
}

static inline void oplus_fod_touch_unregister(void)
{
}
#endif

static int oplus_fod_set_hbm_locked(struct dsi_display *display, bool enabled)
{
	struct dsi_panel *panel = display->panel;
	int ret, clock_ret;

	lockdep_assert_held(&panel->panel_lock);
	if (panel->fingerprint_hbm == enabled && !(enabled && panel->fingerprint_land_dbv))
		return 0;

	ret = dsi_display_clk_ctrl(display->dsi_clk_handle,
				   DSI_ALL_CLKS, DSI_CLK_ON);
	if (ret)
		return ret;

	ret = dsi_panel_set_fingerprint_hbm(panel, enabled,
			dsi_display_scale_backlight(panel, panel->bl_config.bl_level));
	if (!ret && !enabled && panel->power_mode == SDE_MODE_DPMS_ON) {
		if (panel->sunlight_hbm)
			ret = dsi_panel_send_sunlight_hbm(panel, true);
		else
			ret = dsi_display_set_backlight_locked(display,
							       panel->bl_config.bl_level);
	}
	clock_ret = dsi_display_clk_ctrl(display->dsi_clk_handle,
					 DSI_ALL_CLKS, DSI_CLK_OFF);
	if (clock_ret)
		dev_warn(&display->pdev->dev, "Optical fingerprint clock release: %d\n",
			 clock_ret);

	return ret;
}

static int oplus_fod_set_hbm(struct dsi_display *display, bool enabled)
{
	struct dsi_panel *panel = display->panel;
	int ret;

	mutex_lock(&panel->panel_lock);
	WRITE_ONCE(panel->fingerprint_hbm_release_pending, false);
	ret = oplus_fod_set_hbm_locked(display, enabled);
	mutex_unlock(&panel->panel_lock);
	if (!ret && enabled)
		oplus_fod_finish_session(display);

	return ret;
}

static void oplus_fod_notify(bool pressed)
{
	int ready = pressed;
	struct msm_drm_notifier notifier = {
		.id = MSM_DRM_PRIMARY_DISPLAY,
		.data = &ready,
	};

	msm_drm_notifier_call_chain(MSM_DRM_ONSCREENFINGERPRINT_EVENT, &notifier);
}

static bool oplus_fod_uses_session_hbm(const struct dsi_panel *panel)
{
	return panel->bl_config.fod_session &&
		READ_ONCE(panel->power_mode) == SDE_MODE_DPMS_ON;
}

static bool oplus_fod_press_only(const struct dsi_panel *panel)
{
	return panel->bl_config.fod_session &&
		(!panel->bl_config.amb670_curve || READ_ONCE(fod_press_only));
}

/* The panel is in HBM and not on its way down. */
static bool oplus_fod_in_hbm(const struct dsi_panel *panel)
{
	return READ_ONCE(panel->fingerprint_hbm) && !READ_ONCE(panel->fingerprint_land_dbv);
}

static bool oplus_fod_landing(const struct dsi_display *display)
{
	return !READ_ONCE(fod_armed) && READ_ONCE(display->panel->fingerprint_landing) &&
		oplus_fod_uses_session_hbm(display->panel);
}

bool oplus_fod_session_dim(const struct dsi_display *display, bool pressed)
{
	if (display && display == READ_ONCE(fod_display) && oplus_fod_landing(display) &&
	    READ_ONCE(display->panel->bl_config.bl_level))
		return true;

	return display && display == READ_ONCE(fod_display) && READ_ONCE(fod_armed) &&
		oplus_fod_uses_session_hbm(display->panel) &&
		(pressed || !oplus_fod_press_only(display->panel) ||
		 /* The finger may leave the screen before userspace ends the session. */
		 (display->panel->bl_config.amb670_curve &&
		  READ_ONCE(display->panel->fingerprint_hbm))) &&
		READ_ONCE(display->panel->bl_config.bl_level);
}

bool oplus_fod_hbm_pending(const struct dsi_display *display)
{
	/* Callers have already seen the dim layer in this frame. */
	return oplus_fod_session_dim(display, true) && !oplus_fod_landing(display) &&
		!oplus_fod_in_hbm(display->panel);
}

void oplus_fod_start_session(struct dsi_display *display)
{
	struct dsi_panel *panel;
	int ret;

	if (!oplus_fod_hbm_pending(display))
		return;

	panel = display->panel;
	mutex_lock(&panel->panel_lock);
	if (oplus_fod_hbm_pending(display)) {
		WRITE_ONCE(panel->fingerprint_hbm_release_pending, false);
		ret = oplus_fod_set_hbm_locked(display, true);
		if (ret)
			dev_warn_ratelimited(&display->pdev->dev,
					     "Could not enable fingerprint session HBM: %d\n", ret);
	}
	mutex_unlock(&panel->panel_lock);
}

bool oplus_fod_tail_pending(const struct dsi_display *display)
{
	return display && display == READ_ONCE(fod_display) &&
		READ_ONCE(display->panel->fingerprint_hbm_tail_pending);
}

void oplus_fod_finish_session(struct dsi_display *display)
{
	struct dsi_panel *panel;
	int ret;

	if (!oplus_fod_tail_pending(display))
		return;

	panel = display->panel;
	mutex_lock(&panel->panel_lock);
	ret = dsi_display_clk_ctrl(display->dsi_clk_handle, DSI_ALL_CLKS, DSI_CLK_ON);
	if (!ret) {
		ret = dsi_panel_finish_fingerprint_hbm(panel);
		dsi_display_clk_ctrl(display->dsi_clk_handle, DSI_ALL_CLKS, DSI_CLK_OFF);
	}
	if (ret)
		dev_warn_ratelimited(&display->pdev->dev,
				     "Could not finish fingerprint HBM setup: %d\n", ret);
	mutex_unlock(&panel->panel_lock);
}

bool oplus_fod_enter_after_frame(void)
{
	return READ_ONCE(fod_enter_after_frame);
}

bool oplus_fod_exit_after_frame(const struct dsi_display *display)
{
	return READ_ONCE(fod_exit_after_frame) && display &&
		display == READ_ONCE(fod_display) &&
		display->panel->bl_config.amb670_curve &&
		READ_ONCE(display->panel->fingerprint_hbm) &&
		!READ_ONCE(display->panel->fingerprint_hbm_aod);
}

void oplus_fod_complete_frame(struct dsi_display *display, bool pressed)
{
	if (!display || display != READ_ONCE(fod_display) ||
	    !oplus_fod_uses_session_hbm(display->panel))
		return;

	if (!pressed || (READ_ONCE(fod_armed) && oplus_fod_in_hbm(display->panel)))
		oplus_fod_notify(pressed);
}

/*
 * @undimmed: the frame about to be kicked off has no fingerprint dim layer.
 * HBM must end with that frame, even if userspace has not released it yet.
 */
void oplus_fod_commit_release(struct dsi_display *display, bool undimmed)
{
	struct dsi_panel *panel;
	int ret;

	if (!display || READ_ONCE(fod_display) != display)
		return;

	panel = display->panel;
	if (!READ_ONCE(panel->fingerprint_hbm_release_pending) &&
	    !(undimmed && panel->bl_config.fod_session &&
	      READ_ONCE(panel->fingerprint_hbm)))
		return;

	mutex_lock(&panel->panel_lock);
	/* Never scan out an undimmed frame in HBM. */
	if (undimmed && panel->bl_config.fod_session && panel->fingerprint_hbm &&
	    !panel->fingerprint_hbm_aod && panel->power_mode == SDE_MODE_DPMS_ON)
		WRITE_ONCE(panel->fingerprint_hbm_release_pending, true);
	if (panel->fingerprint_hbm_release_pending) {
		ret = oplus_fod_set_hbm_locked(display, false);
		if (!ret || !panel->panel_initialized)
			WRITE_ONCE(panel->fingerprint_hbm_release_pending, false);
	}
	mutex_unlock(&panel->panel_lock);
}

static void oplus_fod_release_timeout(struct work_struct *work)
{
	mutex_lock(&fod_lock);
	/* A new press may have cancelled the release while this work was starting. */
	oplus_fod_commit_release(fod_display, false);
	mutex_unlock(&fod_lock);
}

static bool oplus_fod_defer_release(struct dsi_display *display, struct drm_crtc *crtc)
{
	struct dsi_panel *panel = display->panel;
	bool pending;

	mutex_lock(&panel->panel_lock);
	pending = panel->fingerprint_hbm_release_pending || panel->fingerprint_landing;
	if (!pending && READ_ONCE(fod_land_ms) && panel->bl_config.amb670_curve &&
	    panel->bl_config.fod_session && panel->fingerprint_hbm &&
	    !panel->sunlight_hbm && !panel->fingerprint_hbm_aod && panel->power_mode == SDE_MODE_DPMS_ON &&
	    panel->bl_config.bl_level && panel->bl_config.bl_level < FOD_LAND_TOP_LEVEL &&
	    to_sde_crtc_state(crtc->state)->fod_dim_layer.rect.w) {
		WRITE_ONCE(fod_land_frames, 0);
		WRITE_ONCE(panel->fingerprint_landing, true);
		pending = true;
	}
	if (!pending && panel->bl_config.fod_session && panel->fingerprint_hbm &&
	    panel->power_mode == SDE_MODE_DPMS_ON &&
	    (!panel->fingerprint_hbm_aod ||
	     to_sde_crtc_state(crtc->state)->fod_dim_layer.rect.w)) {
		/*
		 * Let the first frame without the dim layer end illumination. That
		 * frame may already be the current state but not kicked off yet.
		 */
		WRITE_ONCE(panel->fingerprint_hbm_release_pending, true);
		mod_delayed_work(system_wq, &fod_release_work,
				 msecs_to_jiffies(FOD_RELEASE_TIMEOUT_MS));
		pending = true;
	}
	mutex_unlock(&panel->panel_lock);

	return pending;
}

static bool oplus_fod_wait_vblank(struct drm_crtc *crtc)
{
	u64 vblank = drm_crtc_vblank_count(crtc);

	return wait_event_timeout(*drm_crtc_vblank_waitqueue(crtc),
				  drm_crtc_vblank_count(crtc) != vblank,
				  msecs_to_jiffies(FOD_VBLANK_TIMEOUT_MS));
}

/* @disarm: the session ends with this release. */
static int oplus_fod_set_pressed(struct dsi_display *display, bool pressed, bool disarm)
{
	struct dsi_panel *panel = display->panel;
	struct drm_crtc *crtc;
	int ret;

	drm_modeset_lock_all(display->drm_dev);
	/*
	 * No frame is checked under these locks. One that saw the session disarmed,
	 * but not yet on the way down, would go out bright and without the dim layer.
	 */
	if (disarm)
		WRITE_ONCE(fod_armed, false);
	if (!display->drm_conn || !display->drm_conn->state ||
	    !display->drm_conn->state->crtc) {
		ret = pressed ? -EAGAIN : oplus_fod_set_hbm(display, false);
		goto unlock;
	}
	crtc = display->drm_conn->state->crtc;
	if (!pressed) {
		if (oplus_fod_defer_release(display, crtc)) {
			ret = 0;
			goto unlock;
		}
		if (READ_ONCE(panel->fingerprint_hbm) &&
		    READ_ONCE(panel->power_mode) == SDE_MODE_DPMS_ON &&
		    !drm_crtc_vblank_get(crtc)) {
			oplus_fod_wait_vblank(crtc);
			drm_crtc_vblank_put(crtc);
		}
		ret = oplus_fod_set_hbm(display, false);
		goto unlock;
	}

	ret = drm_crtc_vblank_get(crtc);
	if (ret) {
		if (ret == -EINVAL)
			ret = -EAGAIN;
		goto unlock;
	}
	ret = oplus_fod_set_hbm(display, true);
	if (!ret && !oplus_fod_wait_vblank(crtc)) {
		oplus_fod_set_hbm(display, false);
		ret = -ETIMEDOUT;
	}
	drm_crtc_vblank_put(crtc);
unlock:
	drm_modeset_unlock_all(display->drm_dev);
	if (!ret)
		oplus_fod_notify(pressed);
	return ret;
}

static bool oplus_fod_wait_for_wake(const struct dsi_panel *panel)
{
	int mode = READ_ONCE(panel->power_mode);

	return panel->bl_config.fod_session && panel->bl_config.amb670_curve &&
		(mode == SDE_MODE_DPMS_LP1 || mode == SDE_MODE_DPMS_LP2) &&
		!READ_ONCE(panel->fingerprint_hbm) &&
		time_before(jiffies, fod_doze_deadline);
}

/*
 * The display woke up after the press. Frame kickoff owns HBM from here, except
 * when the dimmed frame was already kicked off before the panel left AOD.
 */
static int oplus_fod_press_after_wake(struct dsi_display *display)
{
	struct drm_crtc *crtc;
	int ret = -EAGAIN;

	drm_modeset_lock_all(display->drm_dev);
	if (READ_ONCE(display->panel->fingerprint_hbm)) {
		ret = 0;
	} else if (display->drm_conn && display->drm_conn->state &&
		   display->drm_conn->state->crtc) {
		crtc = display->drm_conn->state->crtc;
		if (to_sde_crtc_state(crtc->state)->fod_dim_layer.rect.w) {
			oplus_fod_start_session(display);
			oplus_fod_finish_session(display);
			if (READ_ONCE(display->panel->fingerprint_hbm)) {
				oplus_fod_notify(true);
				ret = 0;
			}
		}
	}
	drm_modeset_unlock_all(display->drm_dev);

	return ret;
}

static int oplus_fod_press(struct dsi_display *display)
{
	if (oplus_fod_wait_for_wake(display->panel))
		return -EAGAIN;
	if (display->panel->bl_config.amb670_curve &&
	    oplus_fod_uses_session_hbm(display->panel))
		return oplus_fod_press_after_wake(display);

	return oplus_fod_set_pressed(display, true, false);
}

static void oplus_fod_retry_press(struct work_struct *work)
{
	int ret;

	mutex_lock(&fod_lock);
	if (!fod_display || !fod_armed || !fod_press_retries)
		goto unlock;

	ret = oplus_fod_press(fod_display);
	if (ret == -EAGAIN && --fod_press_retries) {
		schedule_delayed_work(&fod_press_work, msecs_to_jiffies(FOD_PRESS_RETRY_MS));
	} else {
		fod_press_retries = 0;
		if (ret)
			dev_dbg(&fod_display->pdev->dev, "Optical fingerprint panel readiness: %d\n", ret);
	}

unlock:
	mutex_unlock(&fod_lock);
}

static long oplus_fod_fp_press_locked(bool enable)
{
	long ret;

	lockdep_assert_held(&fod_lock);
	if (fod_armed && oplus_fod_uses_session_hbm(fod_display->panel)) {
		/* The pressed plane signals readiness. The armed session owns HBM. */
		return 0;
	}
	if (enable && !fod_armed)
		return -EAGAIN;

	fod_press_retries = 0;
	cancel_delayed_work(&fod_press_work);
	fod_doze_deadline = jiffies + msecs_to_jiffies(READ_ONCE(fod_doze_wait_ms));
	ret = enable ? oplus_fod_press(fod_display) :
		       oplus_fod_set_pressed(fod_display, false, false);
	if (enable && ret == -EAGAIN) {
		fod_press_retries = FOD_PRESS_RETRIES;
		schedule_delayed_work(&fod_press_work, msecs_to_jiffies(FOD_PRESS_RETRY_MS));
		ret = 0;
	}
	return ret;
}

static long oplus_fod_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	unsigned int enable;
	long ret = 0;

	if (cmd != PANEL_IOCTL_GET_AOD && cmd != PANEL_IOCTL_SET_AOD &&
	    cmd != PANEL_IOCTL_GET_HBM && cmd != PANEL_IOCTL_SET_HBM &&
	    cmd != PANEL_IOCTL_SET_DIMLAYER_HBM && cmd != PANEL_IOCTL_SET_FP_PRESS)
		return -ENOTTY;
	if (cmd != PANEL_IOCTL_GET_AOD && cmd != PANEL_IOCTL_GET_HBM) {
		if (get_user(enable, (unsigned int __user *)arg))
			return -EFAULT;
		if (enable > 1)
			return -EINVAL;
	}

	mutex_lock(&fod_lock);
	if (!fod_display) {
		ret = -ENODEV;
	} else if (cmd == PANEL_IOCTL_GET_AOD) {
		ret = put_user((unsigned int)READ_ONCE(fod_display->panel->aod_low_light),
			       (unsigned int __user *)arg);
	} else if (cmd == PANEL_IOCTL_SET_AOD) {
		ret = oplus_aod_set_light_mode(fod_display, enable);
	} else if (cmd == PANEL_IOCTL_GET_HBM) {
		ret = put_user((unsigned int)READ_ONCE(fod_display->panel->sunlight_hbm),
			       (unsigned int __user *)arg);
	} else if (cmd == PANEL_IOCTL_SET_HBM) {
		ret = oplus_sunlight_set_hbm(fod_display, enable);
	} else if (cmd == PANEL_IOCTL_SET_DIMLAYER_HBM) {
		if (enable) {
			WRITE_ONCE(fod_armed, true);
			cancel_delayed_work(&fod_release_work);
			mutex_lock(&fod_display->panel->panel_lock);
			WRITE_ONCE(fod_display->panel->fingerprint_hbm_release_pending, false);
			WRITE_ONCE(fod_display->panel->fingerprint_landing, false);
			mutex_unlock(&fod_display->panel->panel_lock);
		} else {
			fod_press_retries = 0;
			cancel_delayed_work(&fod_press_work);
			ret = oplus_fod_set_pressed(fod_display, false, true);
		}
	} else {
		ret = oplus_fod_fp_press_locked(enable);
	}
	mutex_unlock(&fod_lock);
	return ret;
}

static const struct file_operations oplus_fod_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = oplus_fod_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static struct miscdevice oplus_fod_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "oplus_display",
	.fops = &oplus_fod_fops,
	.mode = 0600,
};

/* The table alpha in 1/16 steps, zero if there is none. */
static u32 oplus_fod_table_alpha(const struct dsi_display *display, u32 brightness)
{
	const __be32 *table;
	u32 last_level, last_alpha, level, alpha;
	int length, i;

	table = of_get_property(display->panel_node, "oplus,dsi-fod-brightness", &length);
	if (!table || length < 2 * sizeof(*table) || length > 128 * sizeof(*table) ||
	    length % (2 * sizeof(*table)))
		return 0;

	last_level = be32_to_cpu(table[0]);
	last_alpha = be32_to_cpu(table[1]);
	if (last_alpha > U8_MAX)
		return 0;
	if (brightness <= last_level)
		return last_alpha * 16;

	for (i = 2; i < length / sizeof(*table); i += 2) {
		level = be32_to_cpu(table[i]);
		alpha = be32_to_cpu(table[i + 1]);
		if (level <= last_level || alpha > U8_MAX || alpha > last_alpha)
			return 0;
		if (brightness <= level)
			return last_alpha * 16 -
				DIV_ROUND_CLOSEST((brightness - last_level) *
						  (last_alpha - alpha) * 16,
						  level - last_level);
		last_level = level;
		last_alpha = alpha;
	}

	return last_alpha * 16;
}

/* The table rows around @dbv, returns the distance from the first one in 1/256. */
static u32 oplus_fod_response(u32 dbv, const struct amb670_fod_response **row)
{
	const struct amb670_fod_response *r = amb670_fod_response;
	u32 i;

	dbv = clamp_t(u32, dbv, r[0].dbv, r[ARRAY_SIZE(amb670_fod_response) - 1].dbv);
	for (i = 0; i < ARRAY_SIZE(amb670_fod_response) - 2 && dbv > r[i + 1].dbv; i++)
		;
	*row = &r[i];

	return (dbv - r[i].dbv) * 256 / (r[i + 1].dbv - r[i].dbv);
}

/* How bright colors are at @dbv against the top of normal mode, in 1/32768. */
static u32 oplus_fod_scale(u32 dbv)
{
	const struct amb670_fod_response *row;
	u32 part = oplus_fod_response(dbv, &row);

	return (row[0].scale * (256 - part) + row[1].scale * part) / 256;
}

/* What to send for amb670_fod_codes[@i], in 1/256. */
static u32 oplus_fod_dark_point(const struct amb670_fod_response *row, u32 part, u32 color,
				u32 i)
{
	return row[0].dark[color][i] * (256 - part) + row[1].dark[color][i] * part;
}

/*
 * The code to send at @dbv for a dark color in the dimmed frame, so that it looks
 * like it does without the dim layer at @level_dbv. @color is 0 for red, 1 for
 * green and 2 for blue, @alpha is the opacity of the dim layer.
 */
u32 oplus_fod_dark_code(u32 dbv, u32 level_dbv, u32 alpha, u32 color, u32 code)
{
	const u32 last = amb670_fod_codes[AMB670_FOD_CODES - 1], open = U8_MAX - alpha;
	const struct amb670_fod_response *row;
	u32 part, i, x0, x1, y0, y1, value;

	if (!code || code >= last || alpha >= U8_MAX)
		return code;

	/* What the panel makes of the color before dimming, in 1/256 of a code. */
	value = code * 256 * U8_MAX / open;
	if (value < last * 256) {
		part = oplus_fod_response(level_dbv, &row);
		for (i = 0; i < AMB670_FOD_CODES - 1 &&
		     oplus_fod_dark_point(row, part, color, i) < value; i++)
			;
		x0 = i ? amb670_fod_codes[i - 1] : 0;
		y0 = i ? oplus_fod_dark_point(row, part, color, i - 1) : 0;
		x1 = amb670_fod_codes[i];
		y1 = oplus_fod_dark_point(row, part, color, i);
		value = x0 * 256 + (x1 - x0) * 256 * (value - y0) / (y1 - y0);
	}
	value = value * open / U8_MAX;
	if (value >= last * 256)
		return code;

	part = oplus_fod_response(dbv, &row);
	for (i = 0; value >= amb670_fod_codes[i] * 256; i++)
		;
	x0 = i ? amb670_fod_codes[i - 1] : 0;
	y0 = i ? oplus_fod_dark_point(row, part, color, i - 1) : 0;
	x1 = amb670_fod_codes[i];
	y1 = oplus_fod_dark_point(row, part, color, i);

	value = DIV_ROUND_CLOSEST(y0 + (y1 - y0) * (value - x0 * 256) / ((x1 - x0) * 256), 256);
	if (dbv >= 100 && dbv != level_dbv)
		value = clamp((int)value + READ_ONCE(fod_press_trim[color]), 0, (int)last);

	return value;
}

/*
 * The next step of the way down: the panel brightness and the dim alpha which
 * brings it to the requested brightness. The brightness falls by the same part in
 * equal times, a faster start makes dark colors flash green.
 */
static u8 oplus_fod_land_step(const struct dsi_display *display, u32 *dbv)
{
	u32 part = 0, bit, level, low, high, middle, target, scale, from, to;

	level = dsi_panel_fod_dbv(display->panel, READ_ONCE(display->panel->bl_config.bl_level));
	low = level;
	high = AMB670_NORMAL_DBV_MAX;
	target = oplus_fod_scale(low);

	if (READ_ONCE(fod_land_frames)) {
		s64 pause = ktime_ms_delta(ktime_get(), READ_ONCE(fod_land_time));
		u32 time = max(READ_ONCE(fod_land_ms), 1U);

		pause = clamp_t(s64, pause, 0, FOD_LAND_FRAME_MS);
		part = min_t(u32, READ_ONCE(fod_land_passed) + pause, time) * 256 / time;
		if (READ_ONCE(fod_land_ease))
			part = part * part / 256;
	}
	if (part >= 256 || low >= high)
		return 0;

	/* from * (to / from) ^ (part / 256) */
	from = AMB670_FOD_SCALE_MAX;
	to = target;
	for (bit = 128; bit; bit /= 2) {
		scale = int_sqrt(from * to);
		if (part & bit)
			from = scale;
		else
			to = scale;
	}

	while (low < high) {
		middle = (low + high) / 2;
		if (oplus_fod_scale(middle) < from)
			low = middle + 1;
		else
			high = middle;
	}
	if (low > READ_ONCE(fod_land_skip[0]) && low < READ_ONCE(fod_land_skip[1]))
		low = max(level, READ_ONCE(fod_land_skip[0]));
	*dbv = low;

	/*
	 * Keep the dim layer to the end. The brightness goes out before a frame only
	 * with it, without it the panel would be bright for one frame.
	 */
	return max(U8_MAX - DIV_ROUND_CLOSEST(U8_MAX * target, oplus_fod_scale(low)), 1U);
}

void oplus_fod_land(struct dsi_display *display, u32 dbv)
{
	struct dsi_panel *panel;
	int ret;

	if (!display || display != READ_ONCE(fod_display))
		return;

	panel = display->panel;
	mutex_lock(&panel->panel_lock);
	ret = dsi_display_clk_ctrl(display->dsi_clk_handle, DSI_ALL_CLKS, DSI_CLK_ON);
	if (!ret) {
		ret = dsi_panel_land_fingerprint_hbm(panel, dbv);
		dsi_display_clk_ctrl(display->dsi_clk_handle, DSI_ALL_CLKS, DSI_CLK_OFF);
	}
	if (!ret) {
		ktime_t now = ktime_get();
		u32 passed = 0;

		if (fod_land_frames)
			passed = fod_land_passed +
				 clamp_t(s64, ktime_ms_delta(now, fod_land_time), 0,
					 FOD_LAND_FRAME_MS);
		WRITE_ONCE(fod_land_passed, passed);
		WRITE_ONCE(fod_land_time, now);
		WRITE_ONCE(fod_land_frames, fod_land_frames + 1);
	} else {
		dev_warn_ratelimited(&display->pdev->dev,
				     "Could not lower fingerprint brightness: %d\n", ret);
	}
	mutex_unlock(&panel->panel_lock);
}

/* The panel lights, or is about to light, the sensor without HBM. */
static bool oplus_fod_normal_light(const struct dsi_panel *panel)
{
	return READ_ONCE(panel->fingerprint_hbm) ? READ_ONCE(panel->fingerprint_normal_light) :
						   dsi_panel_fod_normal_light(panel);
}

/* Dim strength in 1/16 of an alpha step. */
static u32 oplus_fod_dim_alpha_fine(const struct dsi_display *display, bool aod)
{
	const struct dsi_panel *panel;
	int mode, trim;
	u32 alpha;

	/* The CRTC locks nest inside fod_lock on the fingerprint ioctl path. */
	if (!display || display != READ_ONCE(fod_display))
		return 0;

	panel = display->panel;
	if (!READ_ONCE(fod_armed))
		return 0;
	if (READ_ONCE(panel->fingerprint_hbm_release_pending))
		return 0;

	mode = READ_ONCE(panel->power_mode);
	if (aod && (mode == SDE_MODE_DPMS_LP1 || mode == SDE_MODE_DPMS_LP2))
		return U8_MAX * 16;

	alpha = READ_ONCE(fod_dim_alpha_override);
	if (alpha)
		return alpha * 16;

	alpha = oplus_fod_table_alpha(display, READ_ONCE(panel->bl_config.bl_level));
	if (!alpha || alpha == U8_MAX * 16)
		return alpha;

	/* The table is for HBM. */
	if (!aod && oplus_fod_normal_light(panel))
		alpha = U8_MAX * 16 -
			DIV_ROUND_CLOSEST(U8_MAX * 16 * oplus_fod_scale(dsi_panel_fod_dbv(panel,
						READ_ONCE(panel->bl_config.bl_level))),
					  AMB670_FOD_SCALE_MAX);

	trim = clamp(READ_ONCE(fod_dim_trim), -U8_MAX * 16, U8_MAX * 16);
	return clamp((int)alpha + trim, 16, (U8_MAX - 1) * 16);
}

/* The panel brightness without the fingerprint light. */
u32 oplus_fod_level_dbv(const struct dsi_display *display)
{
	return dsi_panel_fod_dbv(display->panel, READ_ONCE(display->panel->bl_config.bl_level));
}

/*
 * @land_dbv: the panel brightness to set with this frame on the way down, or zero.
 * @dark_dbv: the panel brightness to correct dark colors for, or zero.
 */
u8 oplus_fod_dim_alpha(const struct dsi_display *display, bool aod, u32 *land_dbv,
		       u32 *dark_dbv)
{
	u8 alpha;

	*land_dbv = 0;
	*dark_dbv = 0;
	if (display && display == READ_ONCE(fod_display) && oplus_fod_landing(display)) {
		alpha = aod ? 0 : oplus_fod_land_step(display, land_dbv);
		*dark_dbv = *land_dbv;
		return alpha;
	}

	alpha = DIV_ROUND_CLOSEST(oplus_fod_dim_alpha_fine(display, aod), 16);
	if (alpha && !aod && oplus_fod_normal_light(display->panel))
		*dark_dbv = AMB670_NORMAL_DBV_MAX;

	return alpha;
}

static ssize_t hbm_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct dsi_display *display = READ_ONCE(fod_display);

	if (!display)
		return -ENODEV;

	return sysfs_emit(buf, "%u\n", READ_ONCE(display->panel->sunlight_hbm));
}

/* Same as PANEL_IOCTL_SET_HBM: any non-zero level turns high brightness on. */
static ssize_t hbm_store(struct kobject *kobj, struct kobj_attribute *attr,
			 const char *buf, size_t count)
{
	unsigned int level;
	int ret;

	ret = kstrtouint(buf, 10, &level);
	if (ret)
		return ret;

	mutex_lock(&fod_lock);
	ret = fod_display ? oplus_sunlight_set_hbm(fod_display, level) : -ENODEV;
	mutex_unlock(&fod_lock);
	return ret ? ret : count;
}

static struct kobj_attribute hbm_attr = __ATTR_RW(hbm);

/* Same as PANEL_IOCTL_SET_FP_PRESS. */
static ssize_t notify_fppress_store(struct kobject *kobj, struct kobj_attribute *attr,
				    const char *buf, size_t count)
{
	unsigned int pressed;
	long ret;

	ret = kstrtouint(buf, 10, &pressed);
	if (ret)
		return ret;

	mutex_lock(&fod_lock);
	ret = fod_display ? oplus_fod_fp_press_locked(pressed) : -ENODEV;
	mutex_unlock(&fod_lock);
	return ret ? ret : count;
}

static struct kobj_attribute notify_fppress_attr = __ATTR_WO(notify_fppress);

/*
 * Panel manufacture date and time from register 0xA1, as the OnePlus driver
 * reads it (the Pixelworks colour service uses it). The panel can return
 * dummy data, so retry until the year field is set.
 */
static ssize_t panel_serial_number_show(struct kobject *kobj,
					struct kobj_attribute *attr, char *buf)
{
	/* DCS read: type, last, channel, flags, wait, length (2 bytes), register */
	static const char read_a1[] = {0x06, 0x01, 0x00, 0x0a, 0x00, 0x00, 0x01, 0xa1};
	struct dsi_display *display = READ_ONCE(fod_display);
	const char *vendor = NULL;
	unsigned int len = 11, idx = 4;
	u8 reg[18] = {};
	u64 serial;
	int ret = 0, i;

	if (!display)
		return -ENODEV;
	if (READ_ONCE(display->panel->power_mode) != SDE_MODE_DPMS_ON)
		return 0;

	of_property_read_string(display->panel_node, "oplus,mdss-dsi-vendor-name", &vendor);
	if (vendor && !strcmp(vendor, "AMB655X")) {
		len = 18;
		idx = 11;
	}

	for (i = 0; i < 10; i++) {
		ret = dsi_display_cmd_receive(display, read_a1, sizeof(read_a1), reg, len, NULL);
		if (ret > 0 && reg[idx] >> 4)
			break;
		msleep(20);
	}
	if (ret <= 0 || !(reg[idx] >> 4))
		return sysfs_emit(buf, "Get panel serial number failed, reason:%d", ret);

	serial = (u64)(reg[idx] >> 4) << 56 | (u64)(reg[idx] & 0x0f) << 48 |
		 (u64)(reg[idx + 1] & 0x1f) << 40 | (u64)(reg[idx + 2] & 0x1f) << 32 |
		 (u64)(reg[idx + 3] & 0x3f) << 24 | (u64)(reg[idx + 4] & 0x3f) << 16 |
		 (u64)reg[idx + 5] << 8 | reg[idx + 6];

	return sysfs_emit(buf, "Get panel serial number: %llx\n", serial);
}

static struct kobj_attribute panel_serial_number_attr = __ATTR_RO(panel_serial_number);

static struct attribute *oplus_display_attrs[] = {
	&power_status_attr.attr,
	&dynamic_osc_clock_attr.attr,
	&hbm_attr.attr,
	&notify_fppress_attr.attr,
	&panel_serial_number_attr.attr,
	NULL,
};

static const struct attribute_group oplus_display_group = {
	.attrs = oplus_display_attrs,
};

/* /proc/devinfo/lcd, read by the fingerprint HAL. Registered once: entries stay. */
static void oplus_fod_register_devinfo(struct dsi_display *display)
{
	const char *vendor = NULL, *manufacture = NULL;
	static bool registered;

	if (!IS_ENABLED(CONFIG_OPLUS_DEVICE_IFNO) || registered)
		return;

	of_property_read_string(display->panel_node, "oplus,mdss-dsi-vendor-name", &vendor);
	of_property_read_string(display->panel_node, "oplus,mdss-dsi-manufacture", &manufacture);
	if (!vendor || !manufacture)
		return;

	if (register_device_proc("lcd", (char *)vendor, (char *)manufacture))
		dev_warn(&display->pdev->dev, "Could not register /proc/devinfo/lcd\n");
	else
		registered = true;
}

int oplus_fod_register(struct dsi_display *display)
{
	int ret = 0;

	if (!display->display_type || strcmp(display->display_type, "primary") ||
	    !of_property_present(display->panel_node, "oplus,dsi-fod-brightness"))
		return 0;

	mutex_lock(&fod_lock);
	if (!fod_display) {
		ret = misc_register(&oplus_fod_device);
		if (!ret) {
			int sysfs_ret, touch_ret;

			WRITE_ONCE(fod_display, display);
			oplus_fod_register_devinfo(display);
			fod_kobj = kobject_create_and_add("oplus_display", kernel_kobj);
			if (!fod_kobj) {
				dev_warn(&display->pdev->dev, "Could not create oplus_display sysfs directory\n");
				goto unlock;
			}

			sysfs_ret = sysfs_create_file(fod_kobj, &aod_light_mode_attr.attr);
			if (sysfs_ret)
				dev_warn(&display->pdev->dev, "Could not register AOD light mode: %d\n",
					 sysfs_ret);
			sysfs_ret = sysfs_create_file(fod_kobj, &fod_dim_alpha_attr.attr);
			if (sysfs_ret)
				dev_warn(&display->pdev->dev, "Could not register fingerprint dim alpha: %d\n",
					 sysfs_ret);
			sysfs_ret = sysfs_create_group(fod_kobj, &oplus_display_group);
			if (sysfs_ret)
				dev_warn(&display->pdev->dev, "Could not register display nodes: %d\n",
					 sysfs_ret);
			touch_ret = oplus_fod_touch_register();
			if (touch_ret)
				dev_warn(&display->pdev->dev, "Could not register fp_state: %d\n",
					 touch_ret);
		}
	}
unlock:
	mutex_unlock(&fod_lock);
	return ret;
}

void oplus_fod_unregister(struct dsi_display *display)
{
	mutex_lock(&fod_lock);
	if (fod_display == display) {
		WRITE_ONCE(fod_armed, false);
		WRITE_ONCE(fod_display, NULL);
		fod_press_retries = 0;
		cancel_delayed_work(&fod_press_work);
		cancel_delayed_work(&fod_release_work);
		if (fod_kobj) {
			oplus_fod_touch_unregister();
			kobject_del(fod_kobj);
			kobject_put(fod_kobj);
			fod_kobj = NULL;
		}
		WRITE_ONCE(fod_dim_alpha_override, 0);
		misc_deregister(&oplus_fod_device);
	}
	mutex_unlock(&fod_lock);
}

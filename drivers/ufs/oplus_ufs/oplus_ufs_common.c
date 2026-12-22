// SPDX-License-Identifier: GPL-2.0-only
/*
 * OPLUS UFS common: /proc/devinfo entries for the UFS part and the slow IO
 * trace, ported from the 5.4 driver to the 6.12 vendor hooks.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/blkdev.h>
#include <linux/blk-mq.h>
#include <linux/async.h>
#include <scsi/scsi_device.h>
#include <scsi/scsi_host.h>
#include <scsi/scsi_cmnd.h>
#include <scsi/scsi_proto.h>
#include <ufs/ufshcd.h>
#include <trace/hooks/ufshcd.h>
#include <soc/oplus/device_info.h>

/* 6.12 has no UFS HPB or TurboWrite host support: both report off. */
int ufsplus_tw_status;
EXPORT_SYMBOL(ufsplus_tw_status);
int ufsplus_hpb_status;
EXPORT_SYMBOL(ufsplus_hpb_status);

/* SCSI W-LUN of the UFS device W-LUN, as ufshcd_upiu_wlun_to_scsi_wlun() */
#define OPLUS_UFS_DEVICE_SCSI_WLUN \
	((UFS_UPIU_UFS_DEVICE_WLUN & ~UFS_UPIU_WLUN_ID) | SCSI_W_LUN_BASE)

static struct scsi_device *oplus_ufs_wlun;

/*
 * The hook runs from slave_alloc, before INQUIRY: only remember the device
 * W-LUN here, its vendor/model/rev strings are read once the scan is done.
 */
static void ufs_gen_proc_devinfo_handle(void *data, struct scsi_device *sdev)
{
	if (sdev->lun == OPLUS_UFS_DEVICE_SCSI_WLUN)
		WRITE_ONCE(oplus_ufs_wlun, sdev);
}

static int __init oplus_ufs_devinfo_init(void)
{
	static char temp_version[5];
	static char vendor[9];
	static char model[17];
	struct scsi_device *sdev;
	int ret;

	/* UFS adds its logical units from an async scan */
	async_synchronize_full();
	sdev = READ_ONCE(oplus_ufs_wlun);
	if (!sdev) {
		pr_err("UFS device W-LUN not found, no devinfo\n");
		return 0;
	}

	strscpy(temp_version, sdev->rev, sizeof(temp_version));
	strscpy(vendor, sdev->vendor, sizeof(vendor));
	strscpy(model, sdev->model, sizeof(model));

	ret = register_device_proc("ufs_version", temp_version, vendor);
	if (ret)
		pr_err("Fail register_device_proc ufs_version\n");
	ret = register_device_proc("ufs", model, vendor);
	if (ret)
		pr_err("Fail register_device_proc ufs\n");
	ret = register_device_proc_for_ufsplus("ufsplus_status",
					       &ufsplus_hpb_status,
					       &ufsplus_tw_status);
	if (ret)
		pr_err("Fail register_device_proc_for_ufsplus\n");
	return 0;
}
late_initcall_sync(oplus_ufs_devinfo_init);

/* Check whether this bio carries any data or not. A NULL bio is allowed. */
static inline bool oplus_ufs_bio_has_data(struct bio *bio)
{
	return bio && bio->bi_iter.bi_size &&
	       bio_op(bio) != REQ_OP_DISCARD &&
	       bio_op(bio) != REQ_OP_SECURE_ERASE &&
	       bio_op(bio) != REQ_OP_WRITE_ZEROES;
}

static void ufs_latency_hist_handle(void *data, struct ufs_hba *hba,
				    struct ufshcd_lrb *lrbp)
{
#if defined(CONFIG_TRACING) && defined(DEBUG)
	struct request *rq;
	u64 delta_us;

	if (!lrbp->cmd)
		return;
	rq = scsi_cmd_to_rq(lrbp->cmd);
	delta_us = ktime_us_delta(lrbp->compl_time_stamp,
				  lrbp->issue_time_stamp);
	if (delta_us > 5000 && oplus_ufs_bio_has_data(rq->bio))
		trace_printk("ufs_io_latency:%06llu us, io_type:%s, LBA:%08x, size:%d\n",
			     delta_us, rq_data_dir(rq) == READ ? "R" : "W",
			     (unsigned int)rq->bio->bi_iter.bi_sector,
			     lrbp->cmd->sdb.length);
#endif
}

static int __init oplus_ufs_common_init(void)
{
	int rc;

	rc = register_trace_android_vh_ufs_update_sdev(ufs_gen_proc_devinfo_handle,
						       NULL);
	if (rc)
		pr_err("register_trace_android_vh_ufs_update_sdev failed! rc=%d\n", rc);

	rc = register_trace_android_vh_ufs_compl_command(ufs_latency_hist_handle,
							 NULL);
	if (rc)
		pr_err("register_trace_android_vh_ufs_compl_command failed! rc=%d\n", rc);

	return rc;
}
device_initcall(oplus_ufs_common_init);

MODULE_DESCRIPTION("OPLUS ufs driver common");
MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("Tianwen");

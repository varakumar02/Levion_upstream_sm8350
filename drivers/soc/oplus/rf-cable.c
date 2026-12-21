// SPDX-License-Identifier: GPL-2.0-only
/* Based on the OnePlus RF cable detector in op_ant_detect.c. */

#include <linux/device.h>
#include <linux/gpio/consumer.h>
#include <linux/interrupt.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/proc_fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>

#define RF_CABLE_MAX_GPIOS 5
#define RF_CABLE_DEBOUNCE_MS 500

struct oplus_rf_cable {
	struct gpio_descs *gpios;
	struct delayed_work debounce_work;
	struct device *event_dev;
	int irqs[RF_CABLE_MAX_GPIOS];
	int state;
};

static int oplus_rf_cable_sample(struct oplus_rf_cable *cable)
{
	int state = 0;
	unsigned int i;

	/* rmt_storage expects a decimal digit per GPIO, in board order. */
	for (i = 0; i < cable->gpios->ndescs; i++) {
		int value = gpiod_get_value_cansleep(cable->gpios->desc[i]);

		if (value < 0)
			return value;
		state = state * 10 + value;
	}

	return state;
}

static void oplus_rf_cable_notify(struct oplus_rf_cable *cable, int state)
{
	char *envp[] = {
		state ? "CABLE_STATE=CONNECTED" : "CABLE_STATE=DISCONNECTED",
		NULL,
	};

	if (cable->event_dev)
		kobject_uevent_env(&cable->event_dev->kobj, KOBJ_CHANGE, envp);
}

static void oplus_rf_cable_work(struct work_struct *work)
{
	struct oplus_rf_cable *cable =
		container_of(to_delayed_work(work), struct oplus_rf_cable, debounce_work);
	int state = oplus_rf_cable_sample(cable);

	if (state < 0 || state == READ_ONCE(cable->state))
		return;

	WRITE_ONCE(cable->state, state);
	oplus_rf_cable_notify(cable, state);
}

static irqreturn_t oplus_rf_cable_irq(int irq, void *data)
{
	struct oplus_rf_cable *cable = data;

	mod_delayed_work(system_wq, &cable->debounce_work,
			 msecs_to_jiffies(RF_CABLE_DEBOUNCE_MS));
	return IRQ_HANDLED;
}

static ssize_t oplus_rf_cable_read(struct file *file, char __user *buf,
				   size_t count, loff_t *pos)
{
	struct oplus_rf_cable *cable = pde_data(file_inode(file));
	char value[RF_CABLE_MAX_GPIOS + 2];
	int len;

	len = scnprintf(value, sizeof(value), "%d\n", READ_ONCE(cable->state));
	return simple_read_from_buffer(buf, count, pos, value, len);
}

static const struct proc_ops oplus_rf_cable_proc_ops = {
	.proc_read = oplus_rf_cable_read,
};

static void oplus_rf_cable_remove_proc(void *data)
{
	proc_remove(data);
}

static void oplus_rf_cable_disable_wake(void *data)
{
	int *irq = data;

	disable_irq_wake(*irq);
}

static void oplus_rf_cable_cancel_work(void *data)
{
	struct oplus_rf_cable *cable = data;

	cancel_delayed_work_sync(&cable->debounce_work);
}

static void oplus_rf_cable_destroy_class(void *data)
{
	class_destroy(data);
}

static void oplus_rf_cable_unregister_device(void *data)
{
	device_unregister(data);
}

static int oplus_rf_cable_init_events(struct device *dev,
				      struct oplus_rf_cable *cable)
{
	struct class *event_class;
	int ret;

	if (!of_property_read_bool(dev->of_node, "oem,rf_uevent_feature_enable"))
		return 0;

	event_class = class_create("sdx5x_rf_cable");
	if (IS_ERR(event_class))
		return PTR_ERR(event_class);

	ret = devm_add_action_or_reset(dev, oplus_rf_cable_destroy_class, event_class);
	if (ret)
		return ret;

	cable->event_dev = device_create(event_class, dev, 0, NULL, "rf_cable");
	if (IS_ERR(cable->event_dev))
		return PTR_ERR(cable->event_dev);

	return devm_add_action_or_reset(dev, oplus_rf_cable_unregister_device,
					cable->event_dev);
}

static int oplus_rf_cable_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct proc_dir_entry *proc_dir;
	struct oplus_rf_cable *cable;
	unsigned int i;
	int ret;

	cable = devm_kzalloc(dev, sizeof(*cable), GFP_KERNEL);
	if (!cable)
		return -ENOMEM;

	cable->gpios = devm_gpiod_get_array(dev, "cable", GPIOD_IN);
	if (IS_ERR(cable->gpios))
		return dev_err_probe(dev, PTR_ERR(cable->gpios), "failed to get RF GPIOs\n");
	if (!cable->gpios->ndescs || cable->gpios->ndescs > RF_CABLE_MAX_GPIOS)
		return -EINVAL;

	cable->state = oplus_rf_cable_sample(cable);
	if (cable->state < 0)
		return cable->state;

	ret = oplus_rf_cable_init_events(dev, cable);
	if (ret)
		return ret;

	INIT_DELAYED_WORK(&cable->debounce_work, oplus_rf_cable_work);
	ret = devm_add_action_or_reset(dev, oplus_rf_cable_cancel_work, cable);
	if (ret)
		return ret;

	for (i = 0; i < cable->gpios->ndescs; i++) {
		int irq = gpiod_to_irq(cable->gpios->desc[i]);

		if (irq < 0)
			return irq;
		cable->irqs[i] = irq;

		ret = devm_request_irq(dev, irq, oplus_rf_cable_irq,
				       IRQF_TRIGGER_RISING | IRQF_TRIGGER_FALLING,
				       dev_name(dev), cable);
		if (ret)
			return ret;

		if (!enable_irq_wake(irq)) {
			ret = devm_add_action_or_reset(dev, oplus_rf_cable_disable_wake,
						       &cable->irqs[i]);
			if (ret)
				return ret;
		}
	}

	proc_dir = proc_mkdir("oplus_rf", NULL);
	if (!proc_dir)
		return -ENOMEM;

	ret = devm_add_action_or_reset(dev, oplus_rf_cable_remove_proc, proc_dir);
	if (ret)
		return ret;
	if (!proc_create_data("rf_cable", 0444, proc_dir, &oplus_rf_cable_proc_ops, cable))
		return -ENOMEM;

	oplus_rf_cable_notify(cable, READ_ONCE(cable->state));
	return 0;
}

static const struct of_device_id oplus_rf_cable_of_match[] = {
	{ .compatible = "oem,rf_cable" },
	{ }
};
MODULE_DEVICE_TABLE(of, oplus_rf_cable_of_match);

static struct platform_driver oplus_rf_cable_driver = {
	.probe = oplus_rf_cable_probe,
	.driver = {
		.name = "op_rf_cable",
		.of_match_table = oplus_rf_cable_of_match,
	},
};
module_platform_driver(oplus_rf_cable_driver);

MODULE_DESCRIPTION("Oplus RF cable detection");
MODULE_LICENSE("GPL");

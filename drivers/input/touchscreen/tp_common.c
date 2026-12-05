#include <linux/input/tp_common.h>

bool capacitive_keys_enabled;
struct kobject *touchpanel_kobj;

#define TS_ENABLE_FOPS(type)                                                   \
	static struct kobj_attribute type##_kattr =                            \
		__ATTR(type, (S_IWUSR | S_IRUGO), NULL, NULL);                 \
	int tp_common_set_##type##_ops(struct tp_common_ops *ops)              \
	{                                                                      \
		type##_kattr.show = ops->show;                                 \
		type##_kattr.store = ops->store;                               \
		return sysfs_create_file(touchpanel_kobj,                      \
					 &type##_kattr.attr);                  \
	}                                                                      \
	void tp_common_remove_##type(void)                                     \
	{                                                                      \
		if (touchpanel_kobj)                                           \
			sysfs_remove_file(touchpanel_kobj,                     \
					  &type##_kattr.attr);                 \
	}

TS_ENABLE_FOPS(capacitive_keys)
TS_ENABLE_FOPS(double_tap)
TS_ENABLE_FOPS(fod_status)
TS_ENABLE_FOPS(pen)
TS_ENABLE_FOPS(reversed_keys)

static int __init tp_common_init(void)
{
	touchpanel_kobj = kobject_create_and_add("touchpanel", NULL);
	if (!touchpanel_kobj)
		return -ENOMEM;

	return 0;
}

core_initcall(tp_common_init);

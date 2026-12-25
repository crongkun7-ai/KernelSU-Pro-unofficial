#ifndef __KSU_H_ANTI_WIPE
#define __KSU_H_ANTI_WIPE

#include <linux/types.h>
#include "uapi/supercall.h"

void __init ksu_anti_wipe_init(void);
void __exit ksu_anti_wipe_exit(void);

/* Supercall handlers (manager only, enforced in dispatch table). */
int ksu_anti_wipe_set_whitelist(void __user *arg);
int ksu_anti_wipe_get_log(void __user *arg);

#endif

/*
 * KernelSU Pro anti-wipe kernel guard (experimental, not device-tested).
 *
 * Second line of defence behind the manager-side module scanner: encrypted
 * or packed wipe code cannot be inspected as a file, but it still has to
 * ask the kernel to delete system files or write raw block devices. This
 * feature hooks those LSM points and refuses, unless the caller is a
 * trusted system daemon, the manager/ksud, or covered by a temporary
 * whitelist entry pushed by the manager over supercall.
 *
 * Boundaries (honest): systemless overlay masking is allowed (upper layer
 * lives on /data); recovery/fastboot wipes happen without this kernel and
 * cannot be stopped here. Module isolation is done by the manager/ksud
 * after reading the event log; the kernel only denies, kills the offender
 * process and records the event.
 */
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "feature/anti_wipe.h"
#include "hook/lsm_hook.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_identity.h"
#include "policy/feature.h"

#define AW_PATH_MAX 256
#define AW_WHITELIST_MAX 32
#define AW_LOG_MAX 64

static bool anti_wipe_enabled __read_mostly = true;
static bool anti_wipe_running;
static DEFINE_MUTEX(anti_wipe_mutex);

struct aw_whitelist_entry {
    bool used;
    u32 uid;
    char comm[TASK_COMM_LEN]; /* empty = any comm */
    char path_prefix[128];
    unsigned long expires; /* jiffies */
};

static struct aw_whitelist_entry aw_whitelist[AW_WHITELIST_MAX];
static DEFINE_SPINLOCK(aw_whitelist_lock);

static struct ksu_anti_wipe_event aw_log[AW_LOG_MAX];
static u32 aw_log_head; /* next slot to write */
static u32 aw_log_count;
static DEFINE_SPINLOCK(aw_log_lock);

/* System partition mount points whose contents must not be deleted. */
static const char *const aw_protected_prefixes[] = {
    "/system", "/vendor", "/product", "/system_ext", "/odm", "/apex",
};

/* Block device names that must not be raw-written or erased. */
static const char *const aw_protected_blkdevs[] = {
    "super",   "userdata", "metadata", "system",  "vendor", "product",
    "system_ext", "odm",   "boot",     "init_boot", "vendor_boot", "dtbo",
    "vbmeta",  "persist",  "misc",     "frp",
};

/*
 * Trusted system daemons with legitimate raw partition access (OTA,
 * vold metadata handling, fastbootd rescue). Matching is by comm only,
 * which a root process could spoof; this is an experimental trade-off
 * documented in the test-recruitment notes, not a security boundary.
 */
static const char *const aw_trusted_comms[] = {
    "init", "vold", "update_engine", "snapuserd", "fastbootd", "recovery", "ksud",
};

static bool aw_path_has_prefix(const char *path, const char *prefix)
{
    size_t len = strlen(prefix);

    return !strncmp(path, prefix, len) && (path[len] == '\0' || path[len] == '/');
}

static bool aw_is_protected_path(const char *path)
{
    int i;

    for (i = 0; i < ARRAY_SIZE(aw_protected_prefixes); i++) {
        if (aw_path_has_prefix(path, aw_protected_prefixes[i]))
            return true;
    }
    return false;
}

static bool aw_is_trusted_caller(void)
{
    int i;

    if (current->pid == 1 || is_manager())
        return true;
    for (i = 0; i < ARRAY_SIZE(aw_trusted_comms); i++) {
        if (!strcmp(current->comm, aw_trusted_comms[i]))
            return true;
    }
    return false;
}

static bool aw_whitelisted(const char *path)
{
    unsigned long flags;
    bool ok = false;
    int i;

    spin_lock_irqsave(&aw_whitelist_lock, flags);
    for (i = 0; i < AW_WHITELIST_MAX; i++) {
        struct aw_whitelist_entry *e = &aw_whitelist[i];

        if (!e->used)
            continue;
        if (time_after(jiffies, e->expires)) {
            e->used = false; /* temporary grant expired, auto-revoked */
            continue;
        }
        if (e->uid != current_uid().val)
            continue;
        if (e->comm[0] && strcmp(e->comm, current->comm))
            continue;
        if (aw_path_has_prefix(path, e->path_prefix)) {
            ok = true;
            break;
        }
    }
    spin_unlock_irqrestore(&aw_whitelist_lock, flags);
    return ok;
}

static void aw_record_event(u32 op, const char *path)
{
    unsigned long flags;
    struct ksu_anti_wipe_event *ev;

    spin_lock_irqsave(&aw_log_lock, flags);
    ev = &aw_log[aw_log_head];
    memset(ev, 0, sizeof(*ev));
    ev->time_sec = ktime_get_boottime_seconds();
    ev->uid = current_uid().val;
    ev->pid = current->pid;
    ev->op = op;
    strscpy(ev->comm, current->comm, sizeof(ev->comm));
    strscpy(ev->path, path, sizeof(ev->path));
    aw_log_head = (aw_log_head + 1) % AW_LOG_MAX;
    if (aw_log_count < AW_LOG_MAX)
        aw_log_count++;
    spin_unlock_irqrestore(&aw_log_lock, flags);

    pr_warn("anti_wipe: blocked op=%u uid=%u pid=%d comm=%s path=%s\n", op, current_uid().val, current->pid,
            current->comm, path);
}

/*
 * Deny + kill offender + audit. Killing is skipped for kernel threads.
 * The manager polls the event log via supercall to isolate the module
 * and prompt the user; the kernel cannot attribute a process to a
 * module reliably on its own.
 */
static int aw_deny(u32 op, const char *path)
{
    aw_record_event(op, path);
    if (!(current->flags & PF_KTHREAD))
        force_sig(SIGKILL);
    return -EPERM;
}

/* Resolve a dentry to its mount-relative path. Returns buf or NULL. */
static const char *aw_dentry_path(struct dentry *dentry, char *buf, size_t len)
{
    char *p = dentry_path_raw(dentry, buf, len);

    if (IS_ERR(p))
        return NULL;
    return p;
}

/*
 * A delete/rename/truncate target is protected when its path is under a
 * system partition mount point. Overlay (systemless masking) and
 * read-only filesystems are left alone: overlay whiteouts live on /data
 * and are how normal modules work; ro mounts already refuse writes.
 */
static bool aw_target_protected(struct dentry *dentry, const char *path)
{
    struct super_block *sb = dentry->d_sb;
    const char *fstype = sb && sb->s_type ? sb->s_type->name : "";

    if (!strcmp(fstype, "overlay"))
        return false;
    if (sb && (sb->s_flags & SB_RDONLY))
        return false;
    return aw_is_protected_path(path);
}

static int aw_check_dentry(u32 op, struct dentry *dentry)
{
    char buf[AW_PATH_MAX];
    const char *path;

    if (!anti_wipe_enabled || aw_is_trusted_caller())
        return 0;
    path = aw_dentry_path(dentry, buf, sizeof(buf));
    if (!path || !aw_target_protected(dentry, path))
        return 0;
    if (aw_whitelisted(path))
        return 0;
    return aw_deny(op, path);
}

typedef int (*aw_inode_unlink_fn)(struct inode *dir, struct dentry *dentry);
typedef int (*aw_inode_rmdir_fn)(struct inode *dir, struct dentry *dentry);
typedef int (*aw_inode_rename_fn)(struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
                                  struct dentry *new_dentry, unsigned int flags);
typedef int (*aw_file_open_fn)(struct file *file);
typedef int (*aw_file_ioctl_fn)(struct file *file, unsigned int cmd, unsigned long arg);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
typedef int (*aw_inode_setattr_fn)(struct mnt_idmap *idmap, struct dentry *dentry, struct iattr *attr);
#else
typedef int (*aw_inode_setattr_fn)(struct dentry *dentry, struct iattr *attr);
#endif

static struct ksu_lsm_hook aw_unlink_hook;
static struct ksu_lsm_hook aw_rmdir_hook;
static struct ksu_lsm_hook aw_rename_hook;
static struct ksu_lsm_hook aw_setattr_hook;
static struct ksu_lsm_hook aw_file_open_hook;
static struct ksu_lsm_hook aw_file_ioctl_hook;

static int __nocfi aw_inode_unlink(struct inode *dir, struct dentry *dentry)
{
    int ret = aw_check_dentry(KSU_AW_OP_UNLINK, dentry);

    if (ret)
        return ret;
    if (aw_unlink_hook.original)
        return ((aw_inode_unlink_fn)aw_unlink_hook.original)(dir, dentry);
    return 0;
}

static int __nocfi aw_inode_rmdir(struct inode *dir, struct dentry *dentry)
{
    int ret = aw_check_dentry(KSU_AW_OP_RMDIR, dentry);

    if (ret)
        return ret;
    if (aw_rmdir_hook.original)
        return ((aw_inode_rmdir_fn)aw_rmdir_hook.original)(dir, dentry);
    return 0;
}

static int __nocfi aw_inode_rename(struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
                                   struct dentry *new_dentry, unsigned int flags)
{
    int ret = aw_check_dentry(KSU_AW_OP_RENAME, old_dentry);

    if (ret)
        return ret;
    /* Moving something over a protected path is also destructive. */
    ret = aw_check_dentry(KSU_AW_OP_RENAME, new_dentry);
    if (ret)
        return ret;
    if (aw_rename_hook.original)
        return ((aw_inode_rename_fn)aw_rename_hook.original)(old_dir, old_dentry, new_dir, new_dentry, flags);
    return 0;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int __nocfi aw_inode_setattr(struct mnt_idmap *idmap, struct dentry *dentry, struct iattr *attr)
#else
static int __nocfi aw_inode_setattr(struct dentry *dentry, struct iattr *attr)
#endif
{
    /* Truncating a protected file to a smaller size counts as deletion. */
    if (attr && (attr->ia_valid & ATTR_SIZE) && dentry->d_inode &&
        attr->ia_size < i_size_read(dentry->d_inode)) {
        int ret = aw_check_dentry(KSU_AW_OP_TRUNCATE, dentry);

        if (ret)
            return ret;
    }
    if (aw_setattr_hook.original) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
        return ((aw_inode_setattr_fn)aw_setattr_hook.original)(idmap, dentry, attr);
#else
        return ((aw_inode_setattr_fn)aw_setattr_hook.original)(dentry, attr);
#endif
    }
    return 0;
}

/* Match /dev/block/by-name/<name>, /dev/block/<name>, mapper names. */
static bool aw_is_protected_blkdev_path(const char *path)
{
    const char *base = strrchr(path, '/');
    int i;

    base = base ? base + 1 : path;
    for (i = 0; i < ARRAY_SIZE(aw_protected_blkdevs); i++) {
        if (!strcmp(base, aw_protected_blkdevs[i]))
            return true;
        /* A/B slot suffixes: super_a, boot_b, ... */
        if (!strncmp(base, aw_protected_blkdevs[i], strlen(aw_protected_blkdevs[i])) &&
            (base[strlen(aw_protected_blkdevs[i])] == '_'))
            return true;
    }
    return false;
}

static int aw_check_blkdev(u32 op, struct file *file)
{
    char buf[AW_PATH_MAX];
    char *path;

    if (!anti_wipe_enabled || aw_is_trusted_caller())
        return 0;
    if (!S_ISBLK(file_inode(file)->i_mode))
        return 0;
    path = d_path(&file->f_path, buf, sizeof(buf));
    if (IS_ERR(path) || !aw_is_protected_blkdev_path(path))
        return 0;
    if (aw_whitelisted(path))
        return 0;
    return aw_deny(op, path);
}

static int __nocfi aw_file_open(struct file *file)
{
    if (file->f_mode & FMODE_WRITE) {
        int ret = aw_check_blkdev(KSU_AW_OP_BLKDEV_WRITE, file);

        if (ret)
            return ret;
    }
    if (aw_file_open_hook.original)
        return ((aw_file_open_fn)aw_file_open_hook.original)(file);
    return 0;
}

static int __nocfi aw_file_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    /* Erase/trim/zero ioctls on protected partitions. Values from
     * include/uapi/linux/fs.h; spelled out to avoid header drift. */
    switch (cmd) {
    case 0x1277: /* BLKDISCARD */
    case 0x127c: /* BLKSECDISCARD */
    case 0x127d: /* BLKZEROOUT */
    case 0x127f: /* BLKTRIM (FITRIM shares value space on some trees) */
        if (S_ISBLK(file_inode(file)->i_mode)) {
            int ret = aw_check_blkdev(KSU_AW_OP_BLKDEV_ERASE, file);

            if (ret)
                return ret;
        }
        break;
    default:
        break;
    }
    if (aw_file_ioctl_hook.original)
        return ((aw_file_ioctl_fn)aw_file_ioctl_hook.original)(file, cmd, arg);
    return 0;
}

static struct ksu_lsm_hook aw_unlink_hook = KSU_LSM_HOOK_INIT(inode_unlink, "selinux_inode_unlink", aw_inode_unlink, 0);
static struct ksu_lsm_hook aw_rmdir_hook = KSU_LSM_HOOK_INIT(inode_rmdir, "selinux_inode_rmdir", aw_inode_rmdir, 0);
static struct ksu_lsm_hook aw_rename_hook = KSU_LSM_HOOK_INIT(inode_rename, "selinux_inode_rename", aw_inode_rename, 0);
static struct ksu_lsm_hook aw_setattr_hook =
    KSU_LSM_HOOK_INIT(inode_setattr, "selinux_inode_setattr", aw_inode_setattr, 0);
static struct ksu_lsm_hook aw_file_open_hook = KSU_LSM_HOOK_INIT(file_open, "selinux_file_open", aw_file_open, 0);
static struct ksu_lsm_hook aw_file_ioctl_hook =
    KSU_LSM_HOOK_INIT(file_ioctl, "selinux_file_ioctl", aw_file_ioctl, 0);

static struct ksu_lsm_hook *const aw_hooks[] = {
    &aw_unlink_hook, &aw_rmdir_hook, &aw_rename_hook,
    &aw_setattr_hook, &aw_file_open_hook, &aw_file_ioctl_hook,
};

static int aw_enable(void)
{
    int i, ret, installed = 0;

    for (i = 0; i < ARRAY_SIZE(aw_hooks); i++) {
        ret = ksu_lsm_hook(aw_hooks[i]);
        if (ret) {
            pr_warn("anti_wipe: hook %s failed: %d (guard degraded)\n", aw_hooks[i]->head_name, ret);
        } else {
            installed++;
        }
    }
    pr_info("anti_wipe: %d/%zu hooks installed\n", installed, ARRAY_SIZE(aw_hooks));
    return installed ? 0 : -ENOSYS;
}

static void aw_disable(void)
{
    int i;

    for (i = ARRAY_SIZE(aw_hooks) - 1; i >= 0; i--)
        ksu_lsm_unhook(aw_hooks[i]);
}

static int anti_wipe_feature_get(u64 *value)
{
    *value = anti_wipe_enabled ? 1 : 0;
    return 0;
}

static int anti_wipe_feature_set(u64 value)
{
    bool enable = value != 0;
    int ret = 0;

    mutex_lock(&anti_wipe_mutex);
    anti_wipe_enabled = enable;
    if (enable && !anti_wipe_running) {
        ret = aw_enable();
        if (!ret)
            anti_wipe_running = true;
    } else if (!enable && anti_wipe_running) {
        aw_disable();
        anti_wipe_running = false;
    }
    mutex_unlock(&anti_wipe_mutex);
    pr_info("anti_wipe: set to %d\n", enable);
    return ret;
}

static const struct ksu_feature_handler anti_wipe_handler = {
    .feature_id = KSU_FEATURE_ANTI_WIPE,
    .name = "anti_wipe",
    .get_handler = anti_wipe_feature_get,
    .set_handler = anti_wipe_feature_set,
};

int ksu_anti_wipe_set_whitelist(void __user *arg)
{
    struct ksu_anti_wipe_whitelist_cmd cmd;
    unsigned long flags;
    int i, slot = -1;

    if (copy_from_user(&cmd, arg, sizeof(cmd)))
        return -EFAULT;
    cmd.comm[sizeof(cmd.comm) - 1] = '\0';
    cmd.path_prefix[sizeof(cmd.path_prefix) - 1] = '\0';
    if (!cmd.path_prefix[0] || cmd.path_prefix[0] != '/')
        return -EINVAL;
    if (cmd.timeout_sec == 0 || cmd.timeout_sec > 3600)
        cmd.timeout_sec = 600; /* default 10 minutes, hard cap 1 hour */

    spin_lock_irqsave(&aw_whitelist_lock, flags);
    if (cmd.remove) {
        for (i = 0; i < AW_WHITELIST_MAX; i++) {
            if (aw_whitelist[i].used && aw_whitelist[i].uid == cmd.uid &&
                !strcmp(aw_whitelist[i].path_prefix, cmd.path_prefix))
                aw_whitelist[i].used = false;
        }
        spin_unlock_irqrestore(&aw_whitelist_lock, flags);
        pr_info("anti_wipe: whitelist removed uid=%u path=%s\n", cmd.uid, cmd.path_prefix);
        return 0;
    }
    for (i = 0; i < AW_WHITELIST_MAX; i++) {
        if (!aw_whitelist[i].used || time_after(jiffies, aw_whitelist[i].expires)) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        spin_unlock_irqrestore(&aw_whitelist_lock, flags);
        return -ENOSPC;
    }
    aw_whitelist[slot].used = true;
    aw_whitelist[slot].uid = cmd.uid;
    strscpy(aw_whitelist[slot].comm, cmd.comm, sizeof(aw_whitelist[slot].comm));
    strscpy(aw_whitelist[slot].path_prefix, cmd.path_prefix, sizeof(aw_whitelist[slot].path_prefix));
    aw_whitelist[slot].expires = jiffies + cmd.timeout_sec * HZ;
    spin_unlock_irqrestore(&aw_whitelist_lock, flags);
    pr_info("anti_wipe: whitelist added uid=%u comm=%s path=%s timeout=%us\n", cmd.uid, cmd.comm, cmd.path_prefix,
            cmd.timeout_sec);
    return 0;
}

int ksu_anti_wipe_get_log(void __user *arg)
{
    struct ksu_anti_wipe_get_log_cmd cmd;
    struct ksu_anti_wipe_event *events;
    unsigned long flags;
    u32 i, n;

    if (copy_from_user(&cmd, arg, sizeof(cmd)))
        return -EFAULT;
    events = kcalloc(AW_LOG_MAX, sizeof(*events), GFP_KERNEL);
    if (!events)
        return -ENOMEM;

    spin_lock_irqsave(&aw_log_lock, flags);
    n = aw_log_count;
    for (i = 0; i < n; i++) {
        u32 idx = (aw_log_head + AW_LOG_MAX - n + i) % AW_LOG_MAX;

        events[i] = aw_log[idx];
    }
    spin_unlock_irqrestore(&aw_log_lock, flags);

    cmd.count = n;
    if (copy_to_user(arg, &cmd, sizeof(cmd)) ||
        (n && copy_to_user((void __user *)(uintptr_t)cmd.events, events, n * sizeof(*events)))) {
        kfree(events);
        return -EFAULT;
    }
    kfree(events);
    return 0;
}

void __init ksu_anti_wipe_init(void)
{
    if (ksu_register_feature_handler(&anti_wipe_handler))
        pr_err("anti_wipe: failed to register feature handler\n");
    /* Default on: hard rule applies unless manager/force_feature turns
     * it off for rescue or troubleshooting. */
    mutex_lock(&anti_wipe_mutex);
    if (anti_wipe_enabled && !aw_enable())
        anti_wipe_running = true;
    mutex_unlock(&anti_wipe_mutex);
}

void __exit ksu_anti_wipe_exit(void)
{
    mutex_lock(&anti_wipe_mutex);
    if (anti_wipe_running) {
        aw_disable();
        anti_wipe_running = false;
    }
    mutex_unlock(&anti_wipe_mutex);
    ksu_unregister_feature_handler(KSU_FEATURE_ANTI_WIPE);
}

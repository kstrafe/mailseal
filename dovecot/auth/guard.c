// Pin plaintext Maildirs for the full Dovecot mail_user lifetime. An auth
// lookup alone ends too early to protect a connection already in IMAP IDLE.
#include "lib.h"
#include "fd-util.h"
#include <sys/stat.h>
#include "mail-user.h"
#include "mail-storage-hooks.h"
#include "module-context.h"
#include "strfuncs.h"
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

const char *mailseal_guard_plugin_version = DOVECOT_ABI_VERSION;
static MODULE_CONTEXT_DEFINE_INIT(guard_module, &mail_user_module_register);

struct guard {
    union mail_user_module_context module_ctx;
    int fd;
};

static void guard_deinit(struct mail_user *user)
{
    struct guard *g = MODULE_CONTEXT_REQUIRE(user, guard_module);
    int fd = g->fd;
    g->module_ctx.super.deinit(user);
    i_close_fd(&fd);
}

static bool absent(const char *path)
{
    struct stat st;
    return lstat(path, &st) < 0 && errno == ENOENT;
}

static void guard_created(struct mail_user *user)
{
    const char *home;
    const char *name = user->username;
    // Lock before opt-in too, so adding an address cannot strand older sessions.
    if (strchr(name, '@') == NULL)
        return;
    if (strchr(name, '/') != NULL || mail_user_get_home(user, &home) <= 0)
        goto unavailable;

    const char *base = t_strdup_printf("%s/%s", MAILSEAL_STATE, name);
    int fd = open(t_strconcat(base, ".sessions", NULL),
                  O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        goto unavailable;
    if (flock(fd, LOCK_SH | LOCK_NB) < 0)
        goto close_unavailable;

    // A plaintext lookup can race publication before mail_user creation.
    // Recheck after acquiring the shared lock, including interrupted cutovers.
    const char *sealed = t_strconcat(home, "/sealed", NULL);
    const char *record = t_strconcat(base, ".json", NULL);
    if (user->userdb_fields != NULL &&
        str_array_find(user->userdb_fields, t_strconcat("mail_path=", sealed, "/mail", NULL))) {
        if (!str_array_find(user->userdb_fields, "mail_plugins/mail_crypt=yes") ||
            !str_array_find(user->userdb_fields, "mail_never_cache_fields=*") ||
            access(record, R_OK) < 0 || !absent(t_strconcat(sealed, "/commit", NULL)))
            goto close_unavailable;
        i_close_fd(&fd);
        return;
    }
    if (!absent(sealed) || !absent(record) ||
        !absent(t_strconcat(home, "/mail.plain", NULL)))
        goto close_unavailable;

    struct guard *g = p_new(user->pool, struct guard, 1);
    g->fd = fd;
    struct mail_user_vfuncs *v = user->vlast;
    g->module_ctx.super = *v;
    user->vlast = &g->module_ctx.super;
    v->deinit = guard_deinit;
    MODULE_CONTEXT_SET(user, guard_module, g);
    return;

close_unavailable:
    i_close_fd(&fd);
unavailable:
    user->error = "Mailbox unavailable during migration";
}

static const struct mail_storage_hooks hooks = { .mail_user_created = guard_created };

void mailseal_guard_plugin_init(struct module *module)
{
    mail_storage_hooks_add(module, &hooks);
}

void mailseal_guard_plugin_deinit(void)
{
    mail_storage_hooks_remove(&hooks);
}

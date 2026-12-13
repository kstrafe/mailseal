// Keep the versioned Dovecot ABI here. Rust never dereferences auth_request.
#include "lib.h"
#include "auth.h"
#include "passdb.h"
#include "userdb.h"
#include "auth-request.h"
#include "password-scheme.h"

const char *authdb_mailseal_version = DOVECOT_ABI_VERSION;
extern int mailseal_auth(void *, const char *, const char *, const char *,
                         int (*)(void *, const char *, const char *),
                         void (*)(void *, const char *, const char *));

static int check_hash(void *ctx, const char *password, const char *stored)
{
    struct auth_request *r = ctx;
    const struct password_generate_params params = { .user = r->fields.original_username };
    const char *scheme = password_get_scheme(&stored), *error;
    const unsigned char *bytes;
    size_t size;
    if (scheme == NULL || password_decode(stored, scheme, &bytes, &size, &error) <= 0)
        return -1;
    return password_verify(password, &params, scheme, bytes, size, &error);
}

static void prefetch(void *ctx, const char *name, const char *value)
{
    auth_request_set_field(ctx, t_strconcat("userdb_", name, NULL), value, NULL);
}

static void field(void *ctx, const char *name, const char *value)
{
    auth_request_set_userdb_field(ctx, name, value);
}

static void verify(struct auth_request *r, const char *password, verify_plain_callback_t *cb)
{
    int result = mailseal_auth(r, r->fields.user, r->fields.protocol, password,
                               check_hash, prefetch);
    cb(result == 1 ? PASSDB_RESULT_OK :
       result == 0 ? PASSDB_RESULT_PASSWORD_MISMATCH :
       result == -2 ? PASSDB_RESULT_USER_UNKNOWN :
       PASSDB_RESULT_INTERNAL_FAILURE, r);
}

static void lookup(struct auth_request *r, userdb_callback_t *cb)
{
    auth_request_init_userdb_reply(r);
    int result = mailseal_auth(r, r->fields.user, NULL, NULL, check_hash, field);
    cb(result == 1 ? USERDB_RESULT_OK :
       result == -2 ? USERDB_RESULT_USER_UNKNOWN :
       USERDB_RESULT_INTERNAL_FAILURE, r);
}

static int init_pass(pool_t pool, struct event *event ATTR_UNUSED,
    const struct passdb_parameters *params ATTR_UNUSED,
    struct passdb_module **module, const char **error ATTR_UNUSED)
{
    *module = p_new(pool, struct passdb_module, 1);
    return 0;
}

static int init_user(pool_t pool, struct event *event ATTR_UNUSED,
    const struct userdb_parameters *params ATTR_UNUSED,
    struct userdb_module **module, const char **error ATTR_UNUSED)
{
    *module = p_new(pool, struct userdb_module, 1);
    return 0;
}

static struct passdb_module_interface pass = {
    .name = "mailseal", .preinit = init_pass, .verify_plain = verify
};
static struct userdb_module_interface user = {
    .name = "mailseal", .preinit = init_user, .lookup = lookup
};

void authdb_mailseal_init(void)
{
    passdb_register_module(&pass);
    userdb_register_module(&user);
}

void authdb_mailseal_deinit(void)
{
    userdb_unregister_module(&user);
    passdb_unregister_module(&pass);
}

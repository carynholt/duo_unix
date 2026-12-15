/*
 * SPDX-License-Identifier: GPL-2.0-with-classpath-exception
 *
 * duo.h
 *
 * Copyright (c) 2023 Cisco Systems, Inc. and/or its affiliates
 * All rights reserved.
 */

#ifndef DUO_H
#define DUO_H

#include <stddef.h>  /* size_t */

typedef enum {
    DUO_CONTINUE = -1,		/* continue authentication */
    DUO_OK = 0,			/* great success! */
    DUO_FAIL,			/* nice try */
    DUO_ABORT,			/* give up */
    DUO_LIB_ERROR,			/* unexpected library error */
    DUO_CONN_ERROR,			/* problem connecting */
    DUO_CLIENT_ERROR,		/* you screwed up */
    DUO_SERVER_ERROR,		/* we screwed up */
    DUO_FAIL_SAFE_ALLOW,    /* preauth fails in failsafe mode */
    DUO_FAIL_SECURE_DENY,   /* preauth fails in failsecure mode */ 
} duo_code_t;

#define DUO_FLAG_SYNC	(1 << 0)	/* no incremental status reporting */
#define DUO_FLAG_AUTO	(1 << 1)	/* use default factor without prompt */
#define DUO_FLAG_ENV    (1 << 2)    /* Get factor from environment variable */
#define DUO_FLAG_VERIFIED_PUSH (1 << 3) /* Use verified push factor */

#define DUO_ENV_VAR_NAME "DUO_PASSCODE"

#define DUO_NO_TIMEOUT -1

typedef struct duo_ctx duo_t;

/*
 * Parse INI config file. Returns:
 *    0  success
 *   >0  parse error, value is the offending line number
 *   -1  could not open the file
 *   -2  file is world-readable, or group-readable while not owned by root
 *       (a non-root owner must keep the file readable only by that owner;
 *       a root-owned file may be group-readable, e.g. root:<group> 0640)
 *   -3  internal error (fail closed): stdio buffering could not be
 *       disabled, so a buffered read could leave secret material in an
 *       unscrubbed heap buffer; or memory for a line couldn't be allocated
 */
int duo_parse_config(
    const char *filename,
    int (*callback)(void *arg, const char *section, const char *name, const char *val),
    void *arg
);

/* Open Duo API handle. min_tls is a DUO_MIN_TLS_* value (0 = library
 * default, backwards-compatible). */
duo_t *duo_open(
    const char *host,
    const char *ikey,
    const char *skey,
    const char *progname,
    const char *cafile,
    int https_timeout,
    const char *http_proxy,
    int min_tls
);

/* Override conversation prompt/status functions */
void duo_set_conv_funcs(
    duo_t *d,
    char *(*conv_prompt)(void *conv_arg, const char *prompt, char *buf, size_t bufsz),
    void (*conv_status)(void *conv_arg, const char *msg),
    void *conv_arg
);

/* Reset the conversation prompt/status functions back to default */
void duo_reset_conv_funcs(duo_t *d);

/* Perform Duo authentication */
duo_code_t duo_login(
    duo_t *d,
    const char *username,
    const char *client_ip,
    int flags,
    const char *command,
    const int failmode
);

/* Return error message from last API call */
const char *duo_geterr(duo_t *d);

/* Close API handle. */
duo_t *duo_close(duo_t *d);

duo_code_t duo_sync_time_offset(duo_t *ctx);

/*
 * Structured preauth
 *
 * duo_preauth() calls /auth/v2/preauth and returns the result as C data
 * (result code, device list, capabilities) so a caller can drive its own
 * factor-selection UI. It never calls the conv_prompt/conv_status functions
 * and never builds or parses a text menu. duo_login() is unaffected.
 */

/* Failmode values for duo_preauth(); same values as duo_login()'s failmode. */
#define DUO_FAILMODE_SAFE   0
#define DUO_FAILMODE_SECURE 1

/* Preauth result codes */
typedef enum {
    DUO_PREAUTH_ALLOW  = 0,  /* bypass Duo; server says allow */
    DUO_PREAUTH_AUTH   = 1,  /* proceed to auth; device list populated */
    DUO_PREAUTH_DENY   = 2,  /* server says deny */
    DUO_PREAUTH_ENROLL = 3,  /* user must enroll; enroll_portal_url set */
} duo_preauth_result_t;

/* Device capability bits (duo_device_t.capabilities), from the strings the
 * API returns in each device's "capabilities" array. Unknown strings are
 * ignored. */
#define DUO_CAP_AUTO       (1u << 0)  /* "auto" */
#define DUO_CAP_PUSH       (1u << 1)  /* "push" */
#define DUO_CAP_SMS        (1u << 2)  /* "sms" */
#define DUO_CAP_PHONE      (1u << 3)  /* "phone" (voice call) */
#define DUO_CAP_MOBILE_OTP (1u << 4)  /* "mobile_otp" (Duo Mobile passcode) */

/* A single device returned by /auth/v2/preauth.
 * All string fields are owned by the duo_preauth_resp_t that contains this
 * and are freed by duo_preauth_resp_free(). Display strings (display_name,
 * type, and the response's status_msg and enroll_portal_url) have had
 * control characters replaced with '?'; device and txid are verbatim, since
 * they are sent back to the API. */
typedef struct {
    char        *device;        /* device ID to pass to /auth, never NULL */
    char        *display_name;  /* e.g. "iOS (XXX-XXX-0100)", never NULL */
    char        *type;          /* e.g. "phone", "token"; NULL if absent */
    unsigned int capabilities;  /* bitwise OR of DUO_CAP_* */
    int          is_default;    /* 1 for the device Duo uses for device=auto
                                   (first device with DUO_CAP_AUTO) */
} duo_device_t;

/* Structured response from /auth/v2/preauth.
 * Free with duo_preauth_resp_free(). */
typedef struct {
    duo_preauth_result_t result;
    char *status_msg;           /* human-readable status; NULL if absent or
                                   if result was set by failmode */
    char *enroll_portal_url;    /* result==ENROLL only, NULL if absent.
                                   MUST NOT be logged (FR-LOG-002). */

    /* result==AUTH: device list (n_devices may be 0, devices then NULL) */
    duo_device_t *devices;
    int n_devices;

    /* result==AUTH, if the server returned a Verified Push code. NULL if
     * absent or not a short string of ASCII digits. A caller that offers
     * push MUST show this code to the user. */
    char *verification_code;
    long  verification_code_expiration; /* Duo-server unix time after which
                                           /auth rejects txid, 0 if absent */

    /* result==AUTH: preauth txid to pass to /auth (Verified Push); NULL if
     * absent */
    char *txid;
} duo_preauth_resp_t;

/*
 * Call /auth/v2/preauth for `username` (Verified Push is always requested).
 *
 * Returns DUO_OK on a well-formed preauth response; *resp is populated with
 * the server's result.
 *
 * Returns DUO_CONN_ERROR, DUO_SERVER_ERROR or DUO_CLIENT_ERROR when Duo could
 * not be reached or returned an unusable response (the same cases in which
 * duo_login() applies failmode). *resp is then still populated, with only
 * `result` set: DUO_PREAUTH_ALLOW for DUO_FAILMODE_SAFE, DUO_PREAUTH_DENY for
 * DUO_FAILMODE_SECURE. duo_geterr() describes the error.
 *
 * Any other return code (DUO_FAIL for an API error response, DUO_ABORT for an
 * unexpected HTTP status, DUO_LIB_ERROR, or DUO_CLIENT_ERROR for bad
 * arguments) leaves *resp NULL; the caller must deny access.
 *
 * Whenever *resp is non-NULL the caller must free it with
 * duo_preauth_resp_free().
 */
duo_code_t duo_preauth(
    duo_t *d,
    const char *username,
    const char *client_ip,   /* may be NULL */
    int failmode,
    duo_preauth_resp_t **resp
);

/* Free a response from duo_preauth(). Sensitive fields are zeroed before
 * being freed. NULL is a no-op. */
void duo_preauth_resp_free(duo_preauth_resp_t *resp);

/*
 * Structured async auth. Send POST /auth/v2/auth with a direct factor (push,
 * phone, sms, passcode, or mobile_otp) and handle the result. Async factors
 * (push, phone) poll /auth_status; sync factors (sms, passcode, mobile_otp)
 * return immediately.
 *
 * device:   device ID from duo_preauth_resp_t (required for push/phone/sms;
 *           NULL is accepted for passcode/mobile_otp)
 * factor:   "push", "phone", "sms", "passcode", or "mobile_otp"
 * passcode: OTP for factor="passcode" or "mobile_otp"; NULL otherwise
 * vp_txid:  Verified Push txid from duo_preauth_resp_t.txid; NULL if not VP
 *
 * Returns DUO_OK (approved), DUO_FAIL (denied), DUO_CONN_ERROR,
 * DUO_SERVER_ERROR, DUO_CLIENT_ERROR, or DUO_LIB_ERROR.
 *
 * For factor="sms", DUO_OK means codes were sent; the caller must prompt for
 * the OTP and call duo_auth() again with factor="passcode".
 *
 * Uses ctx->conv_status (set via duo_set_conv_funcs) for status messages from
 * the /auth_status polling loop. FR-LOG-002: vp_txid and passcode are never
 * logged.
 */
duo_code_t duo_auth(
    duo_t *d,
    const char *username,
    const char *client_ip,  /* may be NULL */
    const char *device,     /* device ID; NULL allowed for passcode */
    const char *factor,     /* "push", "phone", "sms", "passcode", "mobile_otp" */
    const char *passcode,   /* OTP; NULL unless factor is passcode/mobile_otp */
    const char *vp_txid     /* Verified Push txid from preauth; NULL if not VP */
);

#endif /* DUO_H */

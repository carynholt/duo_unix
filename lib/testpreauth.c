/*
 * SPDX-License-Identifier: GPL-2.0-with-classpath-exception
 *
 * testpreauth.c
 *
 * Copyright (c) 2023 Cisco Systems, Inc. and/or its affiliates
 * All rights reserved.
 *
 * Test driver for duo_preauth(). Prints the structured response as
 * key=value lines for tests/test_preauth.py. The enrollment portal URL is
 * never printed (FR-LOG-002): only whether it matches $DUO_EXPECT_ENROLL_URL.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "duo.h"

static int conv_calls;

static char *
conv_prompt(void *arg, const char *prompt, char *buf, size_t bufsz)
{
	conv_calls++;
	printf("conv_prompt=%s\n", prompt);
	return (NULL);
}

static void
conv_status(void *arg, const char *msg)
{
	conv_calls++;
	printf("conv_status=%s\n", msg);
}

static const char *
code_name(duo_code_t code)
{
	switch (code) {
	case DUO_CONTINUE:		return "DUO_CONTINUE";
	case DUO_OK:			return "DUO_OK";
	case DUO_FAIL:			return "DUO_FAIL";
	case DUO_ABORT:			return "DUO_ABORT";
	case DUO_LIB_ERROR:		return "DUO_LIB_ERROR";
	case DUO_CONN_ERROR:		return "DUO_CONN_ERROR";
	case DUO_CLIENT_ERROR:		return "DUO_CLIENT_ERROR";
	case DUO_SERVER_ERROR:		return "DUO_SERVER_ERROR";
	case DUO_FAIL_SAFE_ALLOW:	return "DUO_FAIL_SAFE_ALLOW";
	case DUO_FAIL_SECURE_DENY:	return "DUO_FAIL_SECURE_DENY";
	}
	return "UNKNOWN";
}

static const char *
result_name(duo_preauth_result_t result)
{
	switch (result) {
	case DUO_PREAUTH_ALLOW:		return "ALLOW";
	case DUO_PREAUTH_AUTH:		return "AUTH";
	case DUO_PREAUTH_DENY:		return "DENY";
	case DUO_PREAUTH_ENROLL:	return "ENROLL";
	}
	return "UNKNOWN";
}

static void
print_caps(unsigned int caps)
{
	static const struct { unsigned int bit; const char *name; } names[] = {
		{ DUO_CAP_AUTO, "auto" },
		{ DUO_CAP_PUSH, "push" },
		{ DUO_CAP_SMS, "sms" },
		{ DUO_CAP_PHONE, "phone" },
		{ DUO_CAP_MOBILE_OTP, "mobile_otp" },
	};
	size_t i;
	int first = 1;

	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		if (caps & names[i].bit) {
			printf("%s%s", first ? "" : ",", names[i].name);
			first = 0;
		}
	}
}

int
main(int argc, char *argv[])
{
	duo_t *duo;
	duo_code_t code;
	duo_preauth_resp_t *resp = NULL;
	const char *host, *ikey, *skey, *cafile, *expect_url, *err;
	int i, failmode;

	if (argc < 2 || argc > 3) {
		fprintf(stderr, "usage: %s <username> [safe|secure]\n", argv[0]);
		exit(1);
	}
	failmode = DUO_FAILMODE_SAFE;
	if (argc == 3) {
		if (strcmp(argv[2], "secure") == 0) {
			failmode = DUO_FAILMODE_SECURE;
		} else if (strcmp(argv[2], "safe") != 0) {
			failmode = atoi(argv[2]);  /* exercise invalid values */
		}
	}
	if ((host = getenv("DUO_API_HOST")) == NULL ||
	    (ikey = getenv("DUO_IKEY")) == NULL ||
	    (skey = getenv("DUO_SKEY")) == NULL) {
		fprintf(stderr, "missing DUO_API_HOST or DUO_IKEY or "
		    "DUO_SKEY environment\n");
		exit(1);
	}
	cafile = getenv("DUO_CAFILE");
	expect_url = getenv("DUO_EXPECT_ENROLL_URL");

	if ((duo = duo_open(host, ikey, skey, "testpreauth", cafile,
	    5000, NULL, 0)) == NULL) {
		fprintf(stderr, "duo_open failed\n");
		exit(1);
	}
	duo_set_conv_funcs(duo, conv_prompt, conv_status, NULL);

	code = duo_preauth(duo, argv[1], getenv("DUO_CLIENT_IP"), failmode,
	    &resp);

	printf("ret=%s\n", code_name(code));
	err = duo_geterr(duo);
	printf("err=%s\n", err ? err : "");
	printf("conv_calls=%d\n", conv_calls);

	if (resp == NULL) {
		printf("resp=NULL\n");
	} else {
		printf("result=%s\n", result_name(resp->result));
		printf("status_msg=%s\n",
		    resp->status_msg ? resp->status_msg : "(null)");
		/* FR-LOG-002: never print the URL itself. */
		if (resp->enroll_portal_url == NULL) {
			printf("enroll_portal_url=(null)\n");
		} else if (expect_url != NULL &&
		    strcmp(resp->enroll_portal_url, expect_url) == 0) {
			printf("enroll_portal_url=matches\n");
		} else {
			printf("enroll_portal_url=mismatch\n");
		}
		printf("n_devices=%d\n", resp->n_devices);
		printf("devices=%s\n", resp->devices ? "set" : "NULL");
		for (i = 0; i < resp->n_devices; i++) {
			duo_device_t *d = &resp->devices[i];
			printf("device%d=%s|%s|%s|", i, d->device,
			    d->display_name, d->type ? d->type : "(null)");
			print_caps(d->capabilities);
			printf("|default=%d\n", d->is_default);
		}
		printf("txid=%s\n", resp->txid ? resp->txid : "(null)");
		printf("verification_code=%s\n", resp->verification_code ?
		    resp->verification_code : "(null)");
		printf("verification_code_expiration=%ld\n",
		    resp->verification_code_expiration);
	}
	duo_preauth_resp_free(resp);
	duo_close(duo);

	return (0);
}

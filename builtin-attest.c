// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * shirudo attest: TPM-signed evidence on a target; verify and predict
 * on the operator.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/tpm.h>
#include <shirudo/string.h>

#include "builtin.h"
#include "util/attest.h"
#include "util/chain.h"
#include "util/crypto.h"
#include "util/config.h"
#include "util/config_measure.h"
#include "util/enroll.h"
#include "util/eventlog.h"
#include "util/image_runtime.h"
#include "util/help.h"
#include "util/hex.h"
#include "util/http.h"
#include "util/image_config.h"
#include "util/io.h"
#include "util/json.h"
#include "util/keys.h"
#include "util/log.h"
#include "util/malloc.h"
#include "util/measured.h"
#include "util/options.h"
#include "util/paths.h"
#include "util/seal.h"
#include "util/tenant.h"
#include "util/upatch.h"

#define EVIDENCE_MAX		JSON_MAX_BYTES
#define EVENTS_MAX		256

static const struct help_item attest_subcmds[] = {
	{ "verify",    "check an evidence document against the expected state (operator)" },
	{ "predict",   "compute the register value a set of upatches yields (operator)" },
	{ "challenge", "make a credential challenge for an attestation key (operator)" },
	{ "enroll",    "enroll the attestation key with the enrollment service (target)" },
};

enum evidence_opt {
	EVIDENCE_NONCE,
	EVIDENCE_PCRS,
	EVIDENCE_CHALLENGE,
	EVIDENCE_OUTPUT,
};

static const struct opt_spec evidence_opts[] = {
	[EVIDENCE_NONCE] = { "--nonce", 0, 0, "<hex>",
		"freshness value from the verifier (up to 64 bytes)" },
	[EVIDENCE_PCRS] = { "--pcrs", 0, 0, "<list>",
		"PCRs to quote, comma separated (default 0-7,9,11-15)" },
	[EVIDENCE_CHALLENGE] = { "--challenge", 0, 0, "<path>",
		"a challenge from the verifier to activate while attesting, - for stdin" },
	[EVIDENCE_OUTPUT] = { "--output", 'o', 0, "<path>",
		"write the evidence there (0600) instead of stdout, - for stdout" },
};

enum verify_opt {
	VERIFY_EVIDENCE,
	VERIFY_NONCE,
	VERIFY_AK_NAME,
	VERIFY_CERT,
	VERIFY_UPATCH,
	VERIFY_EXPECT,
	VERIFY_TREE_ROOT,
	VERIFY_EXPECT_CHAIN,
	VERIFY_EXPECT_CONFIG_ROOT,
	VERIFY_EXPECT_CONFIG_PCR,
	VERIFY_EXPECT_CONFIG_NVPCR,
	VERIFY_EXPECT_PCR,
	VERIFY_ALLOW_RUNTIME_EVENTS,
	VERIFY_JSON,
	VERIFY_STRICT_ANCHOR,
	VERIFY_EXPECT_CREDENTIAL,
	VERIFY_EK_NAME,
	VERIFY_EXPECT_BIND_PCR,
	VERIFY_REQUIRE_INITRD,
	VERIFY_REQUIRE_P384_EK,
};

static const struct opt_spec verify_opts[] = {
	[VERIFY_EVIDENCE] = { "--evidence", 0, 0, "<path>",
		"the document a target produced, - for stdin" },
	[VERIFY_NONCE] = { "--nonce", 0, 0, "<hex>",
		"the nonce that document was requested with" },
	[VERIFY_AK_NAME] = { "--ak-name", 0, 0, "<hex>",
		"the attestation key name pinned at enrollment" },
	[VERIFY_CERT] = { "--cert", 0, OPT_REPEAT, "<cert.der>",
		"a certificate the target enrolls (repeatable)" },
	[VERIFY_UPATCH] = { "--upatch", 0, OPT_REPEAT, "<file.upatch>",
		"a upatch the target has loaded (repeatable)" },
	[VERIFY_EXPECT] = { "--expect", 0, OPT_REPEAT, "[<kind>:]<name>=<hex>",
		"an installed upatch by name and payload digest, of kind java "
		"or deferred for a Java one or one boot restore deferred" },
	[VERIFY_TREE_ROOT] = { "--tree-root", 0, 0, "<hex>",
		"the upatch tree projection root at boot" },
	[VERIFY_EXPECT_CHAIN] = { "--expect-chain", 0, 0, "<hex>",
		"the register value after the expected events" },
	[VERIFY_EXPECT_CONFIG_ROOT] = { "--expect-config-root", 0, 0, "<hex>",
		"approved config image hash" },
	[VERIFY_EXPECT_CONFIG_PCR] = { "--expect-config-pcr", 0, 0, "<n>",
		"reserved config PCR number" },
	[VERIFY_EXPECT_CONFIG_NVPCR] = { "--expect-config-nvpcr", 0, 0, "<hex>",
		"the config NvPCR's TPM name" },
	[VERIFY_EXPECT_PCR] = { "--expect-pcr", 0, OPT_REPEAT, "<n>=<hex>",
		"a PCR value the quote must carry (repeatable)" },
	[VERIFY_ALLOW_RUNTIME_EVENTS] = { "--allow-runtime-events", 0, 0, NULL,
		"accept loads, unloads and revocations after boot" },
	[VERIFY_JSON] = { "--json", 0, 0, NULL,
		"print one JSON document" },
	[VERIFY_STRICT_ANCHOR] = { "--strict-anchor", 0, 0, NULL,
		"require the anchoring PCR to hold only the anchor" },
	[VERIFY_EXPECT_CREDENTIAL] = { "--expect-credential", 0, 0, "<hex>",
		"the credential the challenge given to the target carried" },
	[VERIFY_EK_NAME] = { "--ek-name", 0, 0, "<hex>",
		"the endorsement key name pinned at enrollment" },
	[VERIFY_EXPECT_BIND_PCR] = { "--expect-bind-pcr", 0, OPT_REPEAT, "<n>=<hex>",
		"a PCR value the register was bound under (repeatable)" },
	[VERIFY_REQUIRE_INITRD] = { "--require-initrd", 0, 0, NULL,
		"fail unless init bound the register from the initrd" },
	[VERIFY_REQUIRE_P384_EK] = { "--require-p384-ek", 0, 0, NULL,
		"fail unless the endorsement key is on P-384" },
};

enum challenge_opt {
	CHALLENGE_EVIDENCE,
	CHALLENGE_AK_NAME,
	CHALLENGE_EK_CA,
	CHALLENGE_EK_NAME,
	CHALLENGE_TRUST_PRESENTED_EK,
	CHALLENGE_REQUIRE_P384_EK,
	CHALLENGE_OUTPUT,
	CHALLENGE_JSON,
};

static const struct opt_spec challenge_opts[] = {
	[CHALLENGE_EVIDENCE] = { "--evidence", 0, 0, "<path>",
		"a target's document carrying its keys, - for stdin" },
	[CHALLENGE_AK_NAME] = { "--ak-name", 0, 0, "<hex>",
		"the attestation key name the challenge is for" },
	[CHALLENGE_EK_CA] = { "--ek-ca", 0, 0, "<bundle>",
		"PEM issuers the endorsement certificate must chain to" },
	[CHALLENGE_EK_NAME] = { "--ek-name", 0, 0, "<hex>",
		"an endorsement key name known out of band" },
	[CHALLENGE_TRUST_PRESENTED_EK] = { "--trust-presented-ek", 0, 0, NULL,
		"accept an endorsement key nothing vouches for" },
	[CHALLENGE_REQUIRE_P384_EK] = { "--require-p384-ek", 0, 0, NULL,
		"refuse an endorsement key that is not on P-384" },
	[CHALLENGE_OUTPUT] = { "--output", 'o', 0, "<path>",
		"write the challenge there (0600), - for stdout" },
	[CHALLENGE_JSON] = { "--json", 0, 0, NULL,
		"print one JSON document" },
};

enum enroll_opt {
	ENROLL_FORCE,
};

static const struct opt_spec enroll_opts[] = {
	[ENROLL_FORCE] = { "--force", 0, 0, NULL,
		"enroll although this key is recorded as enrolled" },
};

enum predict_opt {
	PREDICT_CERT,
	PREDICT_UPATCH,
	PREDICT_EXPECT,
	PREDICT_TREE_ROOT,
	PREDICT_EVENT,
	PREDICT_BIND_PCR,
	PREDICT_JSON,
	PREDICT_WRITER_PUBLIC,
};

static const struct opt_spec predict_opts[] = {
	[PREDICT_CERT] = { "--cert", 0, OPT_REPEAT, "<cert.der>",
		"a certificate the target enrolls (repeatable)" },
	[PREDICT_UPATCH] = { "--upatch", 0, OPT_REPEAT, "<file.upatch>",
		"a upatch the target has loaded (repeatable)" },
	[PREDICT_EXPECT] = { "--expect", 0, OPT_REPEAT, "[<kind>:]<name>=<hex>",
		"an installed upatch by name and payload digest, of kind java "
		"or deferred for a Java one or one boot restore deferred" },
	[PREDICT_TREE_ROOT] = { "--tree-root", 0, 0, "<hex>",
		"the upatch tree projection root at boot" },
	[PREDICT_EVENT] = { "--event", 0, OPT_REPEAT, "<kind>:<name>=<hex>",
		"a load, unload, java-load, java-unload, tree:<seq>, "
		"tree-leave:<tree-id>@<seq> or revoke:<fingerprint> event "
		"after boot" },
	[PREDICT_BIND_PCR] = { "--bind-pcr", 0, OPT_REPEAT, "<n>=<hex>",
		"PCR 9 and 11 values at binding, for the register name" },
	[PREDICT_JSON] = { "--json", 0, 0, NULL,
		"print one JSON document" },
	[PREDICT_WRITER_PUBLIC] = { "--writer-public", 0, 0, "<hex>",
		"init record's 384-byte RSA modulus (with --bind-pcr)" },
};

static const struct help_section attest_help_sections[] = {
	HELP_ITEMS("subcommands:", attest_subcmds),
	HELP_OPTIONS("options:", evidence_opts),
};

static const struct help attest_help = {
	.usage      = "shirudo attest [--nonce <hex>] [--pcrs <list>] "
		      "[--challenge <path>]\n"
		      "                      [-o <path>]\n"
		      "       shirudo attest <subcommand> [<args>...]",
	.summary    = "Without a subcommand, print a TPM-signed evidence "
		      "document for this\ntarget: a quote over the PCRs, the "
		      "certification of the measurement\nregister, this boot's "
		      "eventlog and the firmware and systemd measurement\n"
		      "logs. Given the verifier's challenge, it activates it "
		      "too. Runs on a\ntarget.",
	.sections   = attest_help_sections,
	.n_sections = ARRAY_SIZE(attest_help_sections),
	.footer	    = "Examples:\n"
		      "  shirudo attest --nonce \"$(openssl rand -hex 32)\" "
		      "-o evidence.json\n"
		      "  shirudo help attest verify",
};

static const struct help attest_verify_help = {
	.usage      = "shirudo attest verify --evidence <path> --nonce <hex> "
		      "[options]",
	.summary    = "Check an evidence document against the state expected "
		      "of the target: the\nquote and the register it "
		      "certifies, the keys it was signed with, and the\n"
		      "upatches, certificates and config the eventlog records. "
		      "Runs on the\noperator host and touches no TPM.",
	.sections   = (const struct help_section[]) {
		HELP_OPTIONS("options:", verify_opts),
	},
	.n_sections = 1,
	.footer	    = "Examples:\n"
		      "  shirudo attest verify --evidence evidence.json "
		      "--nonce <hex> \\\n"
		      "      --ak-name <hex> --ek-name <hex> --cert cert.der "
		      "--upatch probe.upatch",
};

static const struct help attest_predict_help = {
	.usage      = "shirudo attest predict --cert <cert.der>... [options]",
	.summary    = "Compute the register value a target reaches with the "
		      "given certificates,\nupatches and events, for verify's "
		      "--expect-chain. With the binding PCR\nvalues and the "
		      "writer key it also computes the register's name. Runs "
		      "on\nthe operator host and touches no TPM.",
	.sections   = (const struct help_section[]) {
		HELP_OPTIONS("options:", predict_opts),
	},
	.n_sections = 1,
	.footer	    = "Examples:\n"
		      "  shirudo attest predict --cert cert.der --upatch "
		      "probe.upatch\n"
		      "  shirudo attest predict --cert cert.der --event "
		      "load:probe=<hex> --json",
};

static const struct help attest_challenge_help = {
	.usage      = "shirudo attest challenge --evidence <path> -o <path>\n"
		      "                         (--ek-ca <bundle> | --ek-name "
		      "<hex> |\n"
		      "                          --trust-presented-ek)\n"
		      "                         [--ak-name <hex>] "
		      "[--require-p384-ek]",
	.summary    = "Make a credential challenge that only the TPM holding "
		      "both the attestation\nkey and the endorsement key of "
		      "the evidence can activate. The target\nanswers it with "
		      "attest --challenge, and verify --expect-credential "
		      "checks\nthe answer. Runs on the operator host and "
		      "touches no TPM.",
	.sections   = (const struct help_section[]) {
		HELP_OPTIONS("options:", challenge_opts),
	},
	.n_sections = 1,
	.footer	    = "Examples:\n"
		      "  shirudo attest challenge --evidence first.json "
		      "--ek-ca ek-roots.pem \\\n"
		      "      -o challenge.json",
};

static const struct help attest_enroll_help = {
	.usage      = "shirudo attest enroll [--force]",
	.summary    = "Have the enrollment service at enroll.url bind this "
		      "target's attestation\nkey to its endorsement key, once "
		      "per key. Runs on a target, from\n"
		      "shirudo-enroll.service at boot.",
	.sections   = (const struct help_section[]) {
		HELP_OPTIONS("options:", enroll_opts),
	},
	.n_sections = 1,
	.footer	    = "Examples:\n"
		      "  shirudo attest enroll\n"
		      "  shirudo attest enroll --force",
};

/* The command a message of the helpers below starts with. */
static const char *attest_cmd = "attest";

static int parse_hex32(const char *what, const char *hex, __u8 out[32])
{
	if (hex_decode(hex, out, 32)) {
		pr_err("%s: %s takes 64 hex characters", attest_cmd, what);
		return -EINVAL;
	}
	return 0;
}

struct members {
	struct measured_upatch	*set;
	size_t				n;
};

static int member_add_file(struct members *m, const char *path)
{
	struct measured_upatch e;
	struct upatch u;
	int ret;

	ret = upatch_open(path, &u);
	if (ret) {
		pr_err("%s: --upatch %s: %s", attest_cmd, path, strerror(-ret));
		return ret;
	}
	measured_upatch_of(&e, &u);
	upatch_close(&u);
	ret = measured_set_add(m->set, &m->n, ATTEST_MEMBERS_MAX, e.name,
			       e.payload_hex, e.type, false);
	if (ret)
		pr_err("%s: --upatch %s: %s", attest_cmd, path,
		       ret == -EEXIST ? "a second upatch of that name" :
		       strerror(-ret));
	return ret;
}

/*
 * name=<hex> for a BPF upatch, java:name=<hex> for a Java one and
 * deferred:name=<hex> for one boot restore left for the tree's sync.
 */
static int member_add_spec(struct members *m, const char *spec)
{
	char hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	char name[UPATCH_NAME_MAX + 1];
	const char *rest = spec;
	bool java, deferred;
	int ret;

	java = str_skip_prefix(&rest, "java:");
	deferred = !java && str_skip_prefix(&rest, "deferred:");
	ret = attest_parse_name_digest(rest, name, payload);
	if (!ret) {
		hex_encode(payload, sizeof(payload), hex);
		ret = measured_set_add(m->set, &m->n, ATTEST_MEMBERS_MAX, name,
				       hex, java ? UPATCH_TYPE_JAVA :
				       UPATCH_TYPE_SIGNED_BPF, deferred);
	}
	if (ret)
		pr_err("%s: --expect '%s': %s", attest_cmd, spec,
		       ret == -EEXIST ? "a second upatch of that name" :
		       ret == -EINVAL ? "not a upatch name and a digest" :
		       strerror(-ret));
	return ret;
}

/* What the init event counts of a certificate: the SHA-256 of its DER. */
static int cert_digest(const char *path, __u8 out[32])
{
	size_t len = 0;
	__u8 *der;
	int ret;

	ret = read_file(path, KEYS_DER_MAX, &der, &len);
	if (!ret) {
		ret = len ? sha256_buffer(der, len, out) : -ENODATA;
		xfree(der, len + 1);
	}
	if (ret)
		pr_err("%s: --cert %s: %s", attest_cmd, path, strerror(-ret));
	return ret;
}

static int apply_event(const char *spec, __u8 chain[32])
{
	const char *colon = strchr(spec, ':');
	char name[UPATCH_NAME_MAX + 1];
	__u8 digest[32], event[32];
	size_t kind_len;
	__u32 type;
	bool load;

	if (!colon || attest_parse_name_digest(colon + 1, name, digest))
		return -EINVAL;
	kind_len = (size_t)(colon - spec);
	if (eventlog_upatch_kind_parse(spec, kind_len, &type, &load)) {
		if (chain_upatch_event(chain_upatch_tag(type, load), name,
				       digest, event))
			return -EIO;
	} else if (span_equals(spec, kind_len, "tree")) {
		__s64 seq;

		if (parse_s64(name, strlen(name), 1, INT64_MAX, &seq))
			return -EINVAL;
		if (chain_tree_event(seq, digest, event))
			return -EIO;
	} else if (span_equals(spec, kind_len, "tree-leave")) {
		char *at = strrchr(name, '@');
		__s64 seq;

		/* <tree-id>@<seq>: the tree and the cursor it was left at. */
		if (!at || at == name ||
		    (size_t)(at - name) > CHAIN_TREE_ID_MAX ||
		    parse_s64(at + 1, strlen(at + 1), 0, INT64_MAX, &seq))
			return -EINVAL;
		*at = '\0';
		if (chain_tree_leave_event(name, seq, digest, event))
			return -EIO;
	} else if (span_equals(spec, kind_len, "revoke")) {
		if (chain_key_event("shirudo-key-revoke", digest, event))
			return -EIO;
	} else {
		return -EINVAL;
	}
	return chain_fold(chain, event) ? -EIO : 0;
}

struct predict {
	struct members	m;
	__u8		cert_shas[KEYS_MAX][32];
	size_t		n_certs;
	__u8		tree_root[32];
	const char	*events[EVENTS_MAX];
	size_t		n_events;
	__u8		bind[2][32];
	bool		have_bind[2];
	__u8		writer_public[TPM_NV_RSA_BYTES];
	bool		have_writer;
	bool		json;
};

/* What predict prints, each value as hex or as the anchor's text. */
struct predict_values {
	char	set_digest[65];
	char	init_event[65];
	char	register_at_boot[65];
	char	register_after_events[65];
	char	nv_name[2 * TPM_NAME_LEN + 1];
	char	anchor[CHAIN_ANCHOR_MAX];
	char	pcr_after_anchor[65];
};

/* 0 to go on, or the exit status: 0 when --help was all it was asked. */
static int predict_parse(struct predict *pr, int argc, const char **argv,
			 bool *done)
{
	struct opt_parser p;
	int opt;

	OPT_INIT(&p, "attest predict", predict_opts, &attest_predict_help, argc,
		 argv, 2);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case PREDICT_CERT:
			if (pr->n_certs >= KEYS_MAX) {
				opt_usage(&p, "at most %d --cert", KEYS_MAX);
				return EXIT_USAGE;
			}
			if (cert_digest(p.value, pr->cert_shas[pr->n_certs]))
				return EXIT_USAGE;
			pr->n_certs++;
			break;
		case PREDICT_UPATCH:
			if (member_add_file(&pr->m, p.value))
				return EXIT_USAGE;
			break;
		case PREDICT_EXPECT:
			if (member_add_spec(&pr->m, p.value))
				return EXIT_USAGE;
			break;
		case PREDICT_TREE_ROOT:
			if (parse_hex32("--tree-root", p.value, pr->tree_root))
				return EXIT_USAGE;
			break;
		case PREDICT_EVENT:
			if (pr->n_events >= EVENTS_MAX) {
				opt_usage(&p, "at most %d --event", EVENTS_MAX);
				return EXIT_USAGE;
			}
			pr->events[pr->n_events++] = p.value;
			break;
		case PREDICT_WRITER_PUBLIC:
			if (hex_decode(p.value, pr->writer_public,
				       sizeof(pr->writer_public))) {
				opt_usage(&p, "invalid RSA-3072 --writer-public");
				return EXIT_USAGE;
			}
			pr->have_writer = true;
			break;
		case PREDICT_JSON:
			pr->json = true;
			break;
		case PREDICT_BIND_PCR: {
			const char *value = NULL;
			int slot = -1;
			__u64 n;

			if (!attest_parse_pcr_value(p.value, &n, &value))
				slot = n == CHAIN_PCR ? 0 :
				       n == CHAIN_PHASE_PCR ? 1 : -1;
			if (slot < 0 || hex_decode(value, pr->bind[slot], 32)) {
				opt_usage(&p, "--bind-pcr takes %u=<hex> or %u=<hex>",
					  CHAIN_PCR, CHAIN_PHASE_PCR);
				return EXIT_USAGE;
			}
			if (pr->have_bind[slot]) {
				opt_usage(&p, "--bind-pcr %llu given twice", n);
				return EXIT_USAGE;
			}
			pr->have_bind[slot] = true;
			break;
		}
		case OPT_ARG:
			opt_usage(&p, "unexpected argument '%s'", p.value);
			return EXIT_USAGE;
		case OPT_DONE:
			*done = true;
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (!pr->n_certs) {
		opt_usage(&p, "takes --cert <cert.der>");
		return EXIT_USAGE;
	}
	if ((pr->have_bind[0] || pr->have_bind[1] || pr->have_writer) &&
	    !(pr->have_bind[0] && pr->have_bind[1] && pr->have_writer)) {
		opt_usage(&p, "--bind-pcr %u=<hex>, --bind-pcr %u=<hex> and --writer-public go together",
			  CHAIN_PCR, CHAIN_PHASE_PCR);
		return EXIT_USAGE;
	}
	return 0;
}

/* The register's name and the anchor init extends into PCR 9 with it. */
static int predict_binding(struct predict *pr, struct predict_values *v)
{
	__u8 branch_written[32], branch_init[32], policy[32];
	__u8 name[TPM_NAME_LEN], anchor_digest[32];

	if (tpm_register_policy(CHAIN_PCR_MASK, pr->bind[0], 2,
				pr->writer_public, branch_written, branch_init,
				policy)) {
		pr_err("attest predict: cannot compute the signed write policy");
		return 1;
	}
	if (tpm_nv_name(NV_INDEX, TPM_REGISTER_ATTRS | TPM_NV_WRITTEN,
			policy, 32, name)) {
		pr_err("attest predict: cannot compute the register name");
		return 1;
	}
	hex_encode(name, sizeof(name), v->nv_name);
	if (chain_anchor(name, v->anchor, sizeof(v->anchor))) {
		pr_err("attest predict: the anchor does not fit");
		return 1;
	}
	if (sha256_buffer(v->anchor, strlen(v->anchor), anchor_digest) ||
	    chain_fold(pr->bind[0], anchor_digest)) {
		pr_err("attest predict: cannot hash PCR %u after the anchor",
		       CHAIN_PCR);
		return 1;
	}
	hex_encode(pr->bind[0], 32, v->pcr_after_anchor);
	return 0;
}

/* Every value before any is printed, so a bad --event prints none. */
static int predict_compute(struct predict *pr, struct predict_values *v)
{
	__u8 cert_sha[32], set_digest[32], init[32], chain[32] = {};
	size_t i;

	if (keys_anchor_digest(pr->cert_shas, pr->n_certs, cert_sha) ||
	    chain_init_event(cert_sha, pr->m.set, pr->m.n, pr->tree_root,
			     set_digest, init) ||
	    chain_fold(chain, init)) {
		pr_err("attest predict: cannot hash the init event");
		return 1;
	}
	hex_encode(set_digest, 32, v->set_digest);
	hex_encode(init, 32, v->init_event);
	hex_encode(chain, 32, v->register_at_boot);
	for (i = 0; i < pr->n_events; i++) {
		int ret = apply_event(pr->events[i], chain);

		if (ret == -EINVAL) {
			pr_err("attest predict: --event '%s' is not <kind>:<name>=<hex>",
			       pr->events[i]);
			return EXIT_USAGE;
		}
		if (ret) {
			pr_err("attest predict: cannot hash the event '%s'",
			       pr->events[i]);
			return 1;
		}
	}
	if (pr->n_events)
		hex_encode(chain, 32, v->register_after_events);
	if (pr->have_writer)
		return predict_binding(pr, v);
	return 0;
}

struct predict_out {
	bool		json;
	struct json_emit e;
};

/* A value predict has no input for is empty: none in text, null in JSON. */
static void predict_kv(struct predict_out *po, const char *label,
		       const char *key, const char *value)
{
	if (po->json && *value)
		json_kv_string(&po->e, key, value);
	else if (po->json)
		json_kv_null(&po->e, key);
	else
		printf("%-22s %s\n", label, *value ? value : "none");
}

static int predict_print(const struct predict_values *v, bool json)
{
	struct predict_out po = { .json = json, .e = { .cap = 4096 } };
	int ret = 0;

	if (json) {
		po.e.buf = xmalloc(po.e.cap);
		if (!po.e.buf)
			return 1;
		json_obj_open(&po.e);
		json_kv_int(&po.e, "schema", 1);
	}
	predict_kv(&po, "Set digest:", "set_digest", v->set_digest);
	predict_kv(&po, "Init event:", "init_event", v->init_event);
	predict_kv(&po, "Register at boot:", "register_at_boot",
		   v->register_at_boot);
	predict_kv(&po, "Register after events:", "register_after_events",
		   v->register_after_events);
	predict_kv(&po, "NV name:", "nv_name", v->nv_name);
	predict_kv(&po, "Anchor:", "anchor", v->anchor);
	predict_kv(&po, "PCR after anchor:", "pcr_after_anchor",
		   v->pcr_after_anchor);
	if (json) {
		json_obj_close(&po.e);
		if (po.e.err) {
			pr_err("attest predict: json encode failed");
			ret = 1;
		} else {
			puts(po.e.buf);
		}
		xfree(po.e.buf, po.e.cap);
	}
	return ret;
}

static int cmd_attest_predict(int argc, const char **argv)
{
	struct predict_values v = {};
	struct predict *pr;
	bool done = false;
	int ret;

	pr = xcalloc(1, sizeof(*pr));
	if (!pr)
		return 1;
	pr->m.set = xcalloc(ATTEST_MEMBERS_MAX, sizeof(*pr->m.set));
	if (!pr->m.set) {
		xfree(pr, sizeof(*pr));
		return 1;
	}
	ret = predict_parse(pr, argc, argv, &done);
	if (!ret && !done)
		ret = predict_compute(pr, &v);
	if (!ret && !done)
		ret = predict_print(&v, pr->json);
	xfree(pr->m.set, ATTEST_MEMBERS_MAX * sizeof(*pr->m.set));
	xfree(pr, sizeof(*pr));
	return ret;
}

/*
 * The report is one check or note per line, OK, FAIL or NOTE then the
 * text, which the JSON form carries as an array of objects.
 */
/*
 * The result of the next checklist line of the report from *pos on, with
 * its text in *text and *len, and *pos moved past it; NULL at the end.
 */
static const char *report_next_check(const char **pos, const char **text,
				     size_t *len)
{
	while (**pos) {
		const char *line = *pos, *nl = strchr(line, '\n');
		size_t line_len = nl ? (size_t)(nl - line) : strlen(line);
		const char *result = NULL, *rest = line;
		size_t mark;

		*pos = line + line_len + (nl ? 1 : 0);
		if (str_skip_prefix(&rest, "  OK    "))
			result = "ok";
		else if (str_skip_prefix(&rest, "  FAIL  "))
			result = "fail";
		else if (str_skip_prefix(&rest, "  NOTE  "))
			result = "note";
		mark = (size_t)(rest - line);
		if (result && line_len > mark) {
			*text = rest;
			*len = line_len - mark;
			return result;
		}
	}
	return NULL;
}

/*
 * The challenge attest challenge wrote, the path and the credential in
 * hex, both NULL when a check failed.
 */
struct challenge_made {
	const char	*path;
	const char	*credential;
};

/* made is NULL for attest verify, which makes no challenge. */
static int report_emit_json(const char *report, const char *verdict,
			    const struct challenge_made *made)
{
	char *buf = xmalloc(ATTEST_REPORT_MAX * 2);
	struct json_emit e = { .buf = buf, .cap = ATTEST_REPORT_MAX * 2 };
	const char *pos, *result, *rest;
	int ret = 0, passed = 0, failed = 0;
	size_t len;

	if (!buf)
		return 1;
	pos = report;
	while ((result = report_next_check(&pos, &rest, &len))) {
		if (!strcmp(result, "fail"))
			failed++;
		else
			passed++;
	}
	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_kv_string(&e, "verdict", verdict);
	json_kv_int(&e, "passed", passed);
	json_kv_int(&e, "failed", failed);
	json_arr_open(&e, "checks");
	pos = report;
	while ((result = report_next_check(&pos, &rest, &len))) {
		char text[ATTEST_REPORT_MAX];
		size_t n = min(len, sizeof(text) - 1);

		memcpy(text, rest, n);
		text[n] = '\0';
		json_obj_open(&e);
		json_kv_string(&e, "result", result);
		json_kv_string(&e, "text", text);
		json_obj_close(&e);
	}
	json_arr_close(&e);
	if (made && made->path) {
		json_kv_string(&e, "challenge", made->path);
		json_kv_string(&e, "credential", made->credential);
	} else if (made) {
		json_kv_null(&e, "challenge");
		json_kv_null(&e, "credential");
	}
	json_obj_close(&e);
	if (e.err) {
		pr_err("%s: encode the JSON report: %s", attest_cmd,
		       strerror(-e.err));
		ret = 1;
	} else {
		puts(buf);
	}
	xfree(buf, ATTEST_REPORT_MAX * 2);
	return ret;
}

/*
 * Takes the config operation lock and the image state, which the
 * dispatcher leaves to attest, once the command has read its input. On a
 * target every shirudo command waits for the lock: one that held it while
 * it waited for its standard input would stall a writer in the same
 * pipeline, such as attest challenge --output=- or attest, waiting for the
 * lock in turn.
 */
static bool attest_unentered;

static int attest_enter(int argc, const char **argv)
{
	if (attest_unentered)
		return 0;
	return image_enter("attest", argc, argv);
}

/* How a message names a file, which is standard input for "-". */
static const char *input_name(const char *path)
{
	return strcmp(path, "-") ? path : "standard input";
}

static int read_evidence(const char *path, char **out, size_t *len)
{
	int ret;

	if (!strcmp(path, "-"))
		ret = read_stream(STDIN_FILENO, EVIDENCE_MAX, out, len);
	else
		ret = read_file(path, EVIDENCE_MAX, out, len);
	if (!ret && !*len) {
		xfree(*out, 1);
		*out = NULL;
		ret = -ENODATA;
	}
	if (ret)
		pr_err("%s: evidence %s: %s", attest_cmd, input_name(path),
		       strerror(-ret));
	return ret;
}

static int cmd_attest_verify(int argc, const char **argv)
{
	bool json = false;
	struct attest_expect x = {};
	__u8 nonce[ATTEST_NONCE_MAX], cert_sha[32], set_digest[32];
	__u8 cert_shas[KEYS_MAX][32];
	size_t n_certs = 0;
	__u8 tree_root[32] = {};
	const char *evidence_path = NULL;
	struct members m = {};
	char *evidence = NULL, *report;
	size_t evidence_len = 0, nonce_len = 0;
	struct opt_parser p;
	bool have_cert = false, have_nonce = false, have_tree_root = false;
	int err, ret = EXIT_USAGE, opt;

	m.set = xcalloc(ATTEST_MEMBERS_MAX, sizeof(*m.set));
	report = xmalloc(ATTEST_REPORT_MAX);
	if (!m.set || !report)
		goto out;
	OPT_INIT(&p, "attest verify", verify_opts, &attest_verify_help, argc,
		 argv, 2);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case VERIFY_EVIDENCE:
			evidence_path = p.value;
			break;
		case VERIFY_NONCE:
			if (hex_decode_max(p.value, nonce, sizeof(nonce),
					   &nonce_len) || !nonce_len) {
				opt_usage(&p, "--nonce must be hex of up to %d bytes",
					  ATTEST_NONCE_MAX);
				goto out;
			}
			have_nonce = true;
			break;
		case VERIFY_AK_NAME:
			if (hex_decode(p.value, x.ak_name, TPM_NAME_LEN)) {
				opt_usage(&p, "--ak-name must be %d hex characters",
					  2 * TPM_NAME_LEN);
				goto out;
			}
			x.have_ak_name = true;
			break;
		case VERIFY_CERT:
			if (n_certs >= KEYS_MAX) {
				opt_usage(&p, "at most %d --cert", KEYS_MAX);
				goto out;
			}
			if (cert_digest(p.value, cert_shas[n_certs]))
				goto out;
			n_certs++;
			have_cert = true;
			break;
		case VERIFY_UPATCH:
			if (member_add_file(&m, p.value))
				goto out;
			break;
		case VERIFY_EXPECT:
			if (member_add_spec(&m, p.value))
				goto out;
			break;
		case VERIFY_TREE_ROOT:
			if (parse_hex32("--tree-root", p.value, tree_root))
				goto out;
			have_tree_root = true;
			break;
		case VERIFY_EXPECT_CONFIG_ROOT:
			if (parse_hex32("--expect-config-root", p.value,
					x.config_root))
				goto out;
			x.have_config_root = true;
			break;
		case VERIFY_EXPECT_CONFIG_PCR: {
			__u64 pcr;

			if (opt_u64(&p, 0, 15, &pcr))
				goto out;
			if (config_measure_pcr_valid(pcr)) {
				opt_usage(&p, "--expect-config-pcr cannot be 9 or 11");
				goto out;
			}
			x.config_pcr = pcr;
			x.have_config_pcr = true;
			break;
		}
		case VERIFY_EXPECT_CONFIG_NVPCR:
			if (hex_decode(p.value, x.config_nvpcr_name, 34)) {
				opt_usage(&p, "--expect-config-nvpcr must be 68 hex characters");
				goto out;
			}
			x.config_pcr = TPM_CONFIG_NVPCR_INDEX;
			x.have_config_pcr = true;
			x.have_config_nvpcr_name = true;
			break;
		case VERIFY_EXPECT_CHAIN:
			if (parse_hex32("--expect-chain", p.value, x.chain))
				goto out;
			x.have_chain = true;
			break;
		case VERIFY_EXPECT_PCR: {
			const char *value;
			__u64 n;

			if (attest_parse_pcr_value(p.value, &n, &value) ||
			    hex_decode(value, x.pcrs[n], 32)) {
				opt_usage(&p, "--expect-pcr takes <pcr>=<hex>, 64 hex characters");
				goto out;
			}
			if (x.pcr_expect_mask & (1u << n)) {
				opt_usage(&p, "--expect-pcr %llu given twice", n);
				goto out;
			}
			x.pcr_expect_mask |= 1u << n;
			break;
		}
		case VERIFY_JSON:
			json = true;
			break;
		case VERIFY_ALLOW_RUNTIME_EVENTS:
			x.allow_runtime_events = true;
			break;
		case VERIFY_STRICT_ANCHOR:
			x.strict_anchor = true;
			break;
		case VERIFY_EXPECT_CREDENTIAL:
			if (parse_hex32("--expect-credential", p.value,
					x.credential))
				goto out;
			x.have_credential = true;
			break;
		case VERIFY_EK_NAME:
			if (attest_parse_ek_name(p.value, x.ek_name,
						 &x.ek_name_len)) {
				opt_usage(&p, "--ek-name must be %d or %d hex characters",
					  2 * TPM_NAME_LEN, 2 * TPM_EK_NAME_LEN);
				goto out;
			}
			x.have_ek_name = true;
			break;
		case VERIFY_EXPECT_BIND_PCR: {
			const char *value;
			__u64 n;

			if (attest_parse_pcr_value(p.value, &n, &value) ||
			    hex_decode(value, x.bind_values[n], 32)) {
				opt_usage(&p, "--expect-bind-pcr takes <pcr>=<hex>, 64 hex characters");
				goto out;
			}
			if (x.bind_expect_mask & (1u << n)) {
				opt_usage(&p, "--expect-bind-pcr %llu given twice", n);
				goto out;
			}
			x.bind_expect_mask |= 1u << n;
			break;
		}
		case VERIFY_REQUIRE_INITRD:
			x.require_initrd = true;
			break;
		case VERIFY_REQUIRE_P384_EK:
			x.require_p384_ek = true;
			break;
		case OPT_ARG:
			opt_usage(&p, "unexpected argument '%s'", p.value);
			goto out;
		case OPT_DONE:
			ret = 0;
			goto out;
		default:
			goto out;
		}
	}
	if (opt_given(&p, VERIFY_EXPECT_CONFIG_PCR) &&
	    opt_given(&p, VERIFY_EXPECT_CONFIG_NVPCR)) {
		opt_usage(&p, "--expect-config-pcr and --expect-config-nvpcr "
			  "exclude each other");
		goto out;
	}
	if (x.have_config_root && !x.have_config_pcr) {
		opt_usage(&p, "--expect-config-root requires --expect-config-pcr "
			  "or --expect-config-nvpcr");
		goto out;
	}
	if (!evidence_path || !have_nonce) {
		opt_usage(&p, "--evidence and --nonce are required");
		goto out;
	}
	if (!have_cert && (m.n || have_tree_root)) {
		opt_usage(&p, "--upatch, --expect and --tree-root describe the init event and need --cert");
		goto out;
	}
	/*
	 * The credential proves that the pinned attestation key sits beside
	 * the endorsement key; recovered on the target, its value says
	 * nothing about which key signed the evidence.
	 */
	if (x.have_credential && !x.have_ak_name) {
		pr_err("attest verify: --expect-credential needs the key the "
		       "challenge was made for; give --ak-name");
		goto out;
	}
	x.nonce = nonce;
	x.nonce_len = nonce_len;
	if (have_cert) {
		if (keys_anchor_digest(cert_shas, n_certs, cert_sha) ||
		    chain_init_event(cert_sha, m.set, m.n, tree_root,
				     set_digest, x.init_event)) {
			pr_err("attest verify: cannot hash the init event");
			goto out;
		}
		x.have_init = true;
		x.members = m.set;
		x.n_members = m.n;
	}
	if (read_evidence(evidence_path, &evidence, &evidence_len))
		goto out;
	if (attest_enter(argc, argv)) {
		ret = 1;
		goto out;
	}
	err = attest_verify(evidence, evidence_len, &x, report,
			    ATTEST_REPORT_MAX);
	if (err == -EINVAL) {
		if (!json)
			fputs(report, stdout);
		pr_err("attest verify: %s is not a shirudo evidence document",
		       input_name(evidence_path));
		ret = 2;
	} else if (json) {
		ret = report_emit_json(report, err ? "fail" : "ok", NULL);
		if (!ret && err)
			ret = 1;
	} else {
		fputs(report, stdout);
		printf("%-22s %s\n", "Verdict:", err ? "FAIL" : "OK");
		ret = err ? 1 : 0;
	}
out:
	xfree(evidence, evidence ? evidence_len + 1 : 0);
	xfree(report, report ? ATTEST_REPORT_MAX : 0);
	xfree(m.set, m.set ? ATTEST_MEMBERS_MAX * sizeof(*m.set) : 0);
	memzero_explicit(&x, sizeof(x));
	return ret;
}

static int cmd_attest_challenge(int argc, const char **argv)
{
	struct attest_challenge_policy pol = {};
	struct challenge_made made = {};
	__u8 credential[TPM_CREDENTIAL_LEN];
	__u8 ak_name[TPM_NAME_LEN], ek_name[TPM_EK_NAME_LEN];
	const char *evidence_path = NULL, *out_path = NULL;
	char *evidence = NULL, *doc = NULL, *report;
	FILE *info;
	char hex[2 * TPM_CREDENTIAL_LEN + 1];
	size_t evidence_len = 0, len = 0, cap = 0;
	int err, ret = EXIT_USAGE, opt;
	struct opt_parser p;
	bool json = false;

	report = xmalloc(ATTEST_REPORT_MAX);
	if (!report)
		return 1;
	OPT_INIT(&p, "attest challenge", challenge_opts, &attest_challenge_help,
		 argc, argv, 2);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case CHALLENGE_EVIDENCE:
			evidence_path = p.value;
			break;
		case CHALLENGE_EK_CA:
			pol.ek_ca = p.value;
			break;
		case CHALLENGE_AK_NAME:
			if (hex_decode(p.value, ak_name, TPM_NAME_LEN)) {
				opt_usage(&p, "--ak-name must be %d hex characters",
					  2 * TPM_NAME_LEN);
				goto out;
			}
			pol.ak_name = ak_name;
			break;
		case CHALLENGE_EK_NAME:
			if (attest_parse_ek_name(p.value, ek_name,
						 &pol.ek_name_len)) {
				opt_usage(&p, "--ek-name must be %d or %d hex characters",
					  2 * TPM_NAME_LEN, 2 * TPM_EK_NAME_LEN);
				goto out;
			}
			pol.ek_name = ek_name;
			break;
		case CHALLENGE_TRUST_PRESENTED_EK:
			pol.trust_presented = true;
			break;
		case CHALLENGE_REQUIRE_P384_EK:
			pol.require_p384_ek = true;
			break;
		case CHALLENGE_OUTPUT:
			out_path = p.value;
			break;
		case CHALLENGE_JSON:
			json = true;
			break;
		case OPT_ARG:
			opt_usage(&p, "unexpected argument '%s'", p.value);
			goto out;
		case OPT_DONE:
			ret = 0;
			goto out;
		default:
			goto out;
		}
	}
	if (!evidence_path || !out_path) {
		opt_usage(&p, "--evidence and --output are required");
		goto out;
	}
	if (json && !strcmp(out_path, "-")) {
		opt_usage(&p, "--json and --output=- both write to standard output");
		goto out;
	}
	if (read_evidence(evidence_path, &evidence, &evidence_len))
		goto out;
	if (attest_enter(argc, argv)) {
		ret = 1;
		goto out;
	}
	/* With the challenge on stdout, what a reader sees goes to stderr. */
	info = strcmp(out_path, "-") ? stdout : stderr;
	err = attest_challenge_make(evidence, evidence_len, &pol,
				    credential, &doc, &len, &cap, report,
				    ATTEST_REPORT_MAX);
	if (!json)
		fputs(report, info);
	if (err == -EBADMSG) {
		pr_err("attest challenge: %s is not a shirudo evidence document",
		       input_name(evidence_path));
		ret = 2;
		goto out;
	}
	if (err == -ENOKEY || err == -EINVAL) {
		pr_err("attest challenge: %s carries no endorsement key",
		       input_name(evidence_path));
		goto out;
	}
	if (err) {
		if (json)
			report_emit_json(report, "fail", &made);
		else
			fprintf(info, "%-22s FAIL\n", "Verdict:");
		ret = 1;
		goto out;
	}
	if (info == stderr) {
		if (fwrite(doc, 1, len, stdout) != len ||
		    fputc('\n', stdout) == EOF || fflush(stdout)) {
			pr_err("attest challenge: write standard output: %s",
			       strerror(errno));
			ret = 1;
			goto out;
		}
	} else {
		struct seal_output out;

		err = seal_output_create(&out, out_path, 0600);
		if (err) {
			pr_err("attest challenge: open %s: %s", out_path,
			       strerror(-err));
			ret = 1;
			goto out;
		}
		err = seal_output_commit(&out, doc, len);
		if (err) {
			pr_err("attest challenge: write %s: %s", out_path,
			       strerror(-err));
			ret = 1;
			goto out;
		}
	}
	hex_encode(credential, sizeof(credential), hex);
	if (json) {
		made.path = out_path;
		made.credential = hex;
		ret = report_emit_json(report, "ok", &made);
		goto out;
	}
	fprintf(info, "%-22s OK\n", "Verdict:");
	fprintf(info, "%-22s %s\n", "Challenge:", out_path);
	fprintf(info, "%-22s %s\n", "Credential:", hex);
	ret = 0;
out:
	memzero_explicit(credential, sizeof(credential));
	xfree(doc, cap);
	xfree(evidence, evidence ? evidence_len + 1 : 0);
	xfree(report, ATTEST_REPORT_MAX);
	return ret;
}

static int cmd_attest_evidence(int argc, const char **argv)
{
	const struct attest_challenge *request;
	struct attest_challenge challenge = {};
	__u8 nonce[ATTEST_NONCE_MAX];
	__u32 mask = ATTEST_PCR_DEFAULT;
	const char *out_path = NULL, *challenge_path = NULL;
	char *doc = NULL;
	size_t nonce_len = 0, len = 0, cap = 0;
	struct opt_parser p;
	int ret, opt;

	OPT_INIT(&p, "attest", evidence_opts, &attest_help, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case EVIDENCE_CHALLENGE:
			challenge_path = p.value;
			break;
		case EVIDENCE_NONCE:
			if (hex_decode_max(p.value, nonce, sizeof(nonce),
					   &nonce_len) || !nonce_len) {
				opt_usage(&p, "--nonce must be hex of up to %d bytes",
					  ATTEST_NONCE_MAX);
				return EXIT_USAGE;
			}
			break;
		case EVIDENCE_PCRS:
			if (attest_parse_pcrs(p.value, &mask)) {
				opt_usage(&p, "--pcrs takes a comma separated list of 0..23");
				return EXIT_USAGE;
			}
			break;
		case EVIDENCE_OUTPUT:
			out_path = p.value;
			break;
		case OPT_ARG:
			opt_usage(&p, "unexpected argument '%s'", p.value);
			return EXIT_USAGE;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (!nonce_len)
		pr_warn("attest: no --nonce; the evidence proves no freshness");
	if (challenge_path) {
		ret = attest_challenge_read(challenge_path, &challenge);
		if (ret == -EINVAL) {
			pr_err("attest: %s is not a shirudo credential challenge",
			       input_name(challenge_path));
			return 2;
		}
		if (ret) {
			pr_err("attest: --challenge %s: %s",
			       input_name(challenge_path), strerror(-ret));
			return 2;
		}
	}
	if (attest_enter(argc, argv))
		return 1;

	request = challenge_path ? &challenge : NULL;
	ret = attest_evidence_config(nonce, nonce_len, mask, request,
				     image_update_context(),
				     &doc, &len, &cap);
	if (ret == -ENXIO) {
		pr_err("attest: no TPM answered (tpm_error)");
		return 1;
	}
	if (ret == -ENODEV) {
		pr_err("attest: register 0x%08X is not bound this boot (tpm_error); run `shirudo init` first",
		       NV_INDEX);
		return 1;
	}
	if (ret == -EKEYREJECTED) {
		pr_err("attest: the TPM refused the challenge; the attestation key or the endorsement key is not this TPM's");
		return 1;
	}
	if (ret) {
		pr_err("attest: evidence failed: %s", strerror(-ret));
		return 1;
	}
	if (out_path && strcmp(out_path, "-")) {
		struct seal_output out;

		ret = seal_output_create(&out, out_path, 0600);
		if (ret) {
			pr_err("attest: open %s: %s", out_path, strerror(-ret));
		} else {
			ret = seal_output_commit(&out, doc, len);
			if (ret)
				pr_err("attest: write %s: %s", out_path,
				       strerror(-ret));
		}
	} else if (fwrite(doc, 1, len, stdout) != len ||
		   fputc('\n', stdout) == EOF || fflush(stdout)) {
		pr_err("attest: write standard output: %s", strerror(errno));
		ret = -EIO;
	}
	xfree(doc, cap);
	return ret ? 1 : 0;
}

/*
 * How an enrollment ended short of success. Each is a word the message
 * carries in parentheses, as tpm_error is in attest's.
 */
enum enroll_failure {
	ENROLL_OK,
	ENROLL_AGAIN,		/* the session is gone: start over */
	ENROLL_NOT_READY,
	ENROLL_UNREACHABLE,
	ENROLL_REFUSED,
	ENROLL_PROTOCOL,
};

static const char *const enroll_failure_names[] = {
	[ENROLL_NOT_READY]	= "enroll_not_ready",
	[ENROLL_UNREACHABLE]	= "enroll_unreachable",
	[ENROLL_REFUSED]	= "enroll_refused",
	[ENROLL_PROTOCOL]	= "enroll_protocol",
};

struct enroll_service {
	const struct config	*cfg;
	struct tls_ca		ca;
};

static int enroll_fail(enum enroll_failure failure, const char *why)
{
	pr_err("attest enroll: %s (%s)", why, enroll_failure_names[failure]);
	return failure;
}

/* The keys this TPM enrolls with, once its register is bound. */
/* The name of this TPM's attestation key, once init bound the register. */
static int enroll_ak(struct enroll_identity *id)
{
	struct tpm_nv_info nv;
	struct tpm *tpm;
	int ret;

	if (tpm_open(&tpm))
		return enroll_fail(ENROLL_NOT_READY, "no TPM answered");
	ret = ENROLL_NOT_READY;
	if (tpm_nv_info(tpm, NV_INDEX, &nv) || !nv.defined || !nv.written)
		enroll_fail(ret, "the register is not bound this boot");
	else if (tpm_ak_name(tpm, id->ak_name))
		enroll_fail(ret, "the TPM made no attestation key");
	else
		ret = ENROLL_OK;
	tpm_close(tpm);
	return ret;
}

/* The endorsement certificate and key the tpm provider names the target by. */
static int enroll_ek(struct enroll_identity *id)
{
	struct tpm_key ek = { .handle = 0 };
	struct tpm *tpm;
	int ret;

	if (tpm_open(&tpm))
		return enroll_fail(ENROLL_NOT_READY, "no TPM answered");
	ret = ENROLL_OK;
	if (tpm_ek_certificate(tpm, id->ek_cert, sizeof(id->ek_cert),
			       &id->ek_cert_len, &id->ek_rsa)) {
		ret = enroll_fail(ENROLL_REFUSED,
				  "the TPM holds no endorsement certificate, which the tpm provider needs");
		goto out;
	}
	if (tpm_ek_create(tpm, id->ek_rsa, &ek) ||
	    ek.name_len > sizeof(id->ek_name) ||
	    ek.public_len > sizeof(id->ek_public)) {
		ret = enroll_fail(ENROLL_NOT_READY,
				  "the TPM made no endorsement key");
		goto out;
	}
	memcpy(id->ek_public, ek.public, ek.public_len);
	id->ek_public_len = ek.public_len;
	memcpy(id->ek_name, ek.name, ek.name_len);
	id->ek_name_len = ek.name_len;
out:
	tpm_key_flush(tpm, &ek);
	tpm_close(tpm);
	return ret;
}

static int enroll_instance(struct enroll_identity *id)
{
	char tag[ENROLL_INSTANCE_ID_SIZE + 1];
	ssize_t n;
	int fd;

	fd = open(ENROLL_INSTANCE_ID_PATH, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return enroll_fail(ENROLL_REFUSED,
				   "no DMI board asset tag, which the aws provider reads the instance ID from");
	do {
		n = read(fd, tag, sizeof(tag));
	} while (n < 0 && errno == EINTR);
	close(fd);
	if (n < 0 || enroll_instance_id(tag, (size_t)n, id->instance_id))
		return enroll_fail(ENROLL_REFUSED,
				   "the DMI board asset tag is no EC2 instance ID");
	return ENROLL_OK;
}

/*
 * What enroll.provider names the target by, read only once the marker
 * turned out not to name this key: a target that is enrolled reads
 * neither, so an endorsement certificate it cannot read does not fail
 * the boot unit, which restarts on failure without a limit.
 */
static int enroll_identify(const struct config *cfg,
			   struct enroll_identity *id)
{
	id->aws = !strcmp(cfg->enroll_provider, "aws");
	return id->aws ? enroll_instance(id) : enroll_ek(id);
}

/* The service's reason, when its refusal reads as one. */
static int enroll_refusal(const struct http_reply *reply)
{
	struct enroll_result result;

	if (enroll_result_parse(reply->body, reply->len, &result) ||
	    result.enrolled)
		return enroll_fail(ENROLL_PROTOCOL,
				   "the service refused without a result");
	if (result.reason == ENROLL_REASON_EXPIRED)
		return ENROLL_AGAIN;
	pr_err("attest enroll: the service refused: %s (%s)",
	       enroll_reason_name(result.reason),
	       enroll_failure_names[ENROLL_REFUSED]);
	return ENROLL_REFUSED;
}

/* One request to the service: ENROLL_OK with the body of a 200 in reply. */
static int enroll_post(struct enroll_service *service, const char *path,
		       const char *body, size_t len, size_t max,
		       struct http_reply *reply)
{
	const struct config *cfg = service->cfg;
	char url[ENROLL_URL_MAX + 32];
	size_t base = strlen(cfg->enroll_url);
	int ret;

	while (base && cfg->enroll_url[base - 1] == '/')
		base--;
	if (strsprintf(url, sizeof(url), "%.*s%s", (int)base, cfg->enroll_url,
		       path) < 0)
		return enroll_fail(ENROLL_PROTOCOL, "enroll.url is too long");
	ret = http_post_json(url, cfg->enroll_ca_file[0] ? &service->ca : NULL,
			     body, len, max, reply);
	if (ret == -EFBIG)
		return enroll_fail(ENROLL_PROTOCOL,
				   "the service's reply is larger than its limit");
	if (ret) {
		pr_err("attest enroll: %s: %s (%s)", url, strerror(-ret),
		       enroll_failure_names[ENROLL_UNREACHABLE]);
		return ENROLL_UNREACHABLE;
	}
	switch (reply->status) {
	case 200:
		return ENROLL_OK;
	case 403:
	case 409:
	case 410:
		return enroll_refusal(reply);
	case 400:
	case 413:
		pr_err("attest enroll: %s: the service did not take the message, HTTP %d (%s)",
		       url, reply->status,
		       enroll_failure_names[ENROLL_PROTOCOL]);
		return ENROLL_PROTOCOL;
	default:
		pr_err("attest enroll: %s: HTTP %d (%s)", url, reply->status,
		       enroll_failure_names[ENROLL_UNREACHABLE]);
		return ENROLL_UNREACHABLE;
	}
}

static int enroll_request(struct enroll_service *service,
			  const struct enroll_identity *id,
			  struct enroll_challenge *challenge)
{
	struct http_reply reply = {};
	size_t len, cap;
	char *doc;
	int ret;

	if (enroll_request_emit(id, &doc, &len, &cap))
		return enroll_fail(ENROLL_PROTOCOL,
				   "the request does not fit its limit");
	ret = enroll_post(service, "/v1/enroll", doc, len,
			  ENROLL_CHALLENGE_MAX, &reply);
	xfree(doc, cap);
	if (!ret && enroll_challenge_parse(reply.body, reply.len, challenge))
		ret = enroll_fail(ENROLL_PROTOCOL,
				  "the service's reply is no challenge");
	http_reply_free(&reply);
	return ret;
}

/* The evidence that answers the challenge, with the credential in it. */
static int enroll_evidence(const struct enroll_challenge *challenge,
			   char **doc, size_t *len, size_t *cap)
{
	int ret;

	ret = attest_evidence_config(challenge->nonce, sizeof(challenge->nonce),
				     ATTEST_PCR_DEFAULT, &challenge->challenge,
				     image_update_context(), doc, len, cap);
	if (ret == -EKEYREJECTED)
		return enroll_fail(ENROLL_REFUSED,
				   "the TPM refused the challenge; the service made it for another attestation key or endorsement key");
	if (ret) {
		pr_err("attest enroll: evidence failed: %s (%s)",
		       strerror(-ret), enroll_failure_names[ENROLL_NOT_READY]);
		return ENROLL_NOT_READY;
	}
	return ENROLL_OK;
}

static int enroll_answer(struct enroll_service *service,
			 const struct enroll_challenge *challenge,
			 struct enroll_result *result)
{
	size_t len, cap, evidence_len, evidence_cap;
	struct http_reply reply = {};
	char *doc, *evidence;
	int ret;

	ret = enroll_evidence(challenge, &evidence, &evidence_len,
			      &evidence_cap);
	if (ret)
		return ret;
	ret = enroll_answer_emit(challenge->session, evidence, evidence_len,
				 &doc, &len, &cap);
	xfree(evidence, evidence_cap);
	if (ret)
		return enroll_fail(ENROLL_PROTOCOL,
				   "the answer does not fit its limit");
	ret = enroll_post(service, "/v1/enroll/answer", doc, len,
			  ENROLL_RESULT_MAX, &reply);
	xfree(doc, cap);
	if (!ret && (enroll_result_parse(reply.body, reply.len, result) ||
		     !result->enrolled))
		ret = enroll_fail(ENROLL_PROTOCOL,
				  "the service's reply is no result");
	http_reply_free(&reply);
	return ret;
}

/*
 * Whether the marker says this key is enrolled with this service, into
 * the tenant of this token: a target moved to another tenant enrolls
 * again.
 */
static bool enroll_recorded(const struct config *cfg,
			    const struct enroll_identity *id,
			    const __u8 tenant_digest[ENROLL_TENANT_DIGEST_LEN])
{
	struct enroll_marker marker;

	return !enroll_marker_read(&marker) &&
	       !memcmp(marker.ak_name, id->ak_name, sizeof(id->ak_name)) &&
	       !strcmp(marker.url, cfg->enroll_url) &&
	       !memneq_explicit(marker.tenant_digest, tenant_digest,
				sizeof(marker.tenant_digest));
}

static int enroll_record(const struct config *cfg,
			 const struct enroll_result *result,
			 const __u8 tenant_digest[ENROLL_TENANT_DIGEST_LEN])
{
	struct enroll_marker marker = {};
	char text[ENROLL_MARKER_MAX + 1];
	size_t len;
	int ret;

	memcpy(marker.ak_name, result->ak_name, sizeof(marker.ak_name));
	memcpy(marker.node_id, result->node_id, sizeof(marker.node_id));
	memcpy(marker.url, cfg->enroll_url, sizeof(marker.url));
	memcpy(marker.tenant_digest, tenant_digest,
	       sizeof(marker.tenant_digest));
	ret = enroll_marker_emit(&marker, text, sizeof(text), &len);
	if (!ret)
		ret = seal_write_file(ENROLL_MARKER_PATH, text, len, 0644);
	if (ret)
		pr_err("attest enroll: enrolled, but %s was not written: %s",
		       ENROLL_MARKER_PATH, strerror(-ret));
	return ret;
}

static int enroll_once(struct enroll_service *service,
		       const struct enroll_identity *id,
		       struct enroll_result *result)
{
	struct enroll_challenge challenge;
	int ret;

	ret = enroll_request(service, id, &challenge);
	if (!ret)
		ret = enroll_answer(service, &challenge, result);
	if (!ret && (!result->have_ak_name ||
		     memcmp(result->ak_name, id->ak_name, sizeof(id->ak_name))))
		ret = enroll_fail(ENROLL_PROTOCOL,
				  "the service enrolled another attestation key");
	return ret;
}

/*
 * The authority enroll.ca_file names, when it names one. With a config
 * image active it is read from the image: the image is signed, and a
 * path is root's to mount over.
 */
static int enroll_authority_read(const struct config *cfg, struct cert *cert)
{
	const char *ca = cfg->enroll_ca_file;
	int ret;

	if (!ca[0])
		return 0;
	ret = keys_read_authority(ca, cert);
	if (ret)
		pr_err("attest enroll: enroll.ca_file %s cannot be read%s: %s",
		       ca, image_config_active() ? " from the config image" : "",
		       strerror(-ret));
	return ret;
}

/*
 * The token tenant.token_file names, read as enroll.ca_file is, or
 * none when it is unset: whether a key enrolls without one is the
 * service's to decide.
 */
static int enroll_tenant_read(const struct config *cfg,
			      struct enroll_identity *id)
{
	const char *path = cfg->tenant_token_file;
	int ret;

	if (!path[0])
		return 0;
	ret = tenant_token_read(path, id->tenant_token);
	if (ret)
		pr_err("attest enroll: tenant.token_file %s cannot be read%s: %s",
		       path,
		       image_config_active() ? " from the config image" : "",
		       ret == -EINVAL ? "it holds no tenant token" :
		       strerror(-ret));
	return ret;
}

/*
 * The exit status of a failed enrollment. A refusal, a broken exchange,
 * invalid settings and a token file that holds no token come back the
 * same until the operator changes something, so they exit with
 * ENROLL_EXIT_FINAL, which shirudo-enroll.service does not restart on; a
 * TPM that is not ready or a service that does not answer can pass on the
 * next try.
 */
#define ENROLL_EXIT_FINAL	3

static int enroll_exit(int failure)
{
	return failure == ENROLL_REFUSED || failure == ENROLL_PROTOCOL ?
	       ENROLL_EXIT_FINAL : 1;
}

/* The exchange with the service, with the token id holds. */
static int enroll_exchange(const struct config *cfg,
			   const struct enroll_identity *id,
			   struct enroll_result *result)
{
	struct enroll_service service = { .cfg = cfg };
	struct cert authority = {};
	int ret;

	if (enroll_authority_read(cfg, &authority))
		return 1;
	service.ca.cert = &authority;
	ret = enroll_once(&service, id, result);
	if (ret == ENROLL_AGAIN)
		ret = enroll_once(&service, id, result);
	tls_ca_cleanup(&service.ca);
	cert_free(&authority);
	if (ret == ENROLL_AGAIN)
		ret = enroll_fail(ENROLL_UNREACHABLE,
				  "the service lost the session twice");
	return ret ? enroll_exit(ret) : 0;
}

/* Enrolls with the token id holds, unless the marker says it is enrolled. */
static int enroll_with_token(const struct config *cfg,
			     struct enroll_identity *id, bool force)
{
	__u8 tenant_digest[ENROLL_TENANT_DIGEST_LEN];
	struct enroll_result result;
	int ret;

	if (enroll_tenant_digest(id->tenant_token, tenant_digest))
		return 1;
	if (!force && enroll_recorded(cfg, id, tenant_digest))
		return 0;
	ret = enroll_identify(cfg, id);
	if (ret)
		return enroll_exit(ret);
	ret = enroll_exchange(cfg, id, &result);
	if (ret)
		return ret;
	if (enroll_record(cfg, &result, tenant_digest))
		return 1;
	text_sanitize(result.node_id, strlen(result.node_id), false);
	pr_info("attest enroll: enrolled as %s", result.node_id);
	return 0;
}

static int enroll(const struct config *cfg, bool force)
{
	static struct enroll_identity id;
	int ret;

	if (enroll_ak(&id)) {
		ret = 1;
	} else {
		ret = enroll_tenant_read(cfg, &id);
		if (ret == -EINVAL)
			ret = ENROLL_EXIT_FINAL;
		else if (ret)
			ret = 1;
		else
			ret = enroll_with_token(cfg, &id, force);
	}
	memzero_explicit(&id, sizeof(id));
	return ret;
}

static int cmd_attest_enroll(int argc, const char **argv)
{
	struct config cfg __cleanup(config_clear);
	struct opt_parser p;
	bool force = false;
	int ret, opt;

	OPT_INIT(&p, "attest enroll", enroll_opts, &attest_enroll_help, argc,
		 argv, 2);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case ENROLL_FORCE:
			force = true;
			break;
		case OPT_ARG:
			opt_usage(&p, "unexpected argument '%s'", p.value);
			return EXIT_USAGE;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	ret = config_load(&cfg);
	if (ret) {
		pr_err("attest enroll: settings: %s", strerror(-ret));
		return 1;
	}
	if (!cfg.enroll_valid) {
		pr_err("attest enroll: the enroll.* settings are invalid; `shirudo config` prints them");
		return ENROLL_EXIT_FINAL;
	}
	if (!cfg.enroll_url[0]) {
		pr_info("attest enroll: enroll.url is not set; nothing to enroll");
		return 0;
	}
	if (!cfg.tenant_valid) {
		pr_err("attest enroll: the tenant.* settings are invalid; `shirudo config` prints them");
		return ENROLL_EXIT_FINAL;
	}
	return enroll(&cfg, force);
}

int cmd_attest(int argc, const char **argv)
{
	if (argc >= 2 && is_help(argv[1])) {
		print_help(&attest_help);
		return 0;
	}
	if (argc >= 2 && is_list_cmds(argv[1])) {
		print_subcmd_list(attest_subcmds,
				  ARRAY_SIZE(attest_subcmds));
		return 0;
	}
	if (argc >= 2 && argv[1][0] != '-') {
		const char *sub;

		sub = resolve_subcommand("attest", argv[1],
					 attest_subcmds,
					 ARRAY_SIZE(attest_subcmds));

		if (!sub)
			return EXIT_USAGE;
		if ((!strcmp(sub, "enroll") || !strcmp(sub, "predict")) &&
		    attest_enter(argc, argv))
			return 1;
		if (!strcmp(sub, "verify")) {
			attest_cmd = "attest verify";
			return cmd_attest_verify(argc, argv);
		}
		if (!strcmp(sub, "challenge")) {
			attest_cmd = "attest challenge";
			return cmd_attest_challenge(argc, argv);
		}
		if (!strcmp(sub, "enroll"))
			return cmd_attest_enroll(argc, argv);
		attest_cmd = "attest predict";
		return cmd_attest_predict(argc, argv);
	}
	return cmd_attest_evidence(argc, argv);
}

int cmd_attest_unentered(int argc, const char **argv)
{
	attest_unentered = true;
	return cmd_attest(argc, argv);
}

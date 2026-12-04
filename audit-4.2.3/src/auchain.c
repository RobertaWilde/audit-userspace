/* auchain.c -- Audit log hash-chain sealing and verification utility
 *
 * Copyright 2026 Red Hat Inc.
 * All Rights Reserved.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#include "config.h"

#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit-chain.h"

static void print_general_usage(FILE *stream)
{
	fprintf(stream,
		"Usage: auchain <command> [options] [file...]\n"
		"\n"
		"Commands:\n"
		"  seal    Add sequence/previous-value/current-value chain records\n"
		"  verify  Read every chain record and locate gaps or truncation\n"
		"\n"
		"Run 'auchain <command> --help' for command-specific options.\n");
}

static void print_seal_usage(FILE *stream)
{
	fprintf(stream,
		"Usage: auchain seal [options]\n"
		"\n"
		"  -i, --input <file>   Read plain audit records from file (default: stdin)\n"
		"  -o, --output <file> Write chained records to file (default: stdout)\n"
		"      --start <seq>    First 32-bit sequence (default: 1)\n"
		"      --no-anchor      Do not append the terminal chain anchor\n"
		"      --sidecar        Write <output>.chain tail anchor sidecar\n"
		"  -h, --help           Show this help\n"
		"  -V, --version        Show version\n");
}

static void print_verify_usage(FILE *stream)
{
	fprintf(stream,
		"Usage: auchain verify [options] [file...]\n"
		"\n"
		"  -h, --help             Show this help\n"
		"  -V, --version          Show version\n"
		"      --no-anchor        Do not require a terminal anchor\n"
		"      --allow-unchained  Accept legacy logs without chain records\n"
		"      --start <seq>      Expected first sequence (default: 1)\n"
		"      --sidecar <file>   Use an explicit tail anchor sidecar\n"
		"      --no-sidecar       Do not read <file>.chain automatically\n"
		"\n"
		"With no file argument, verify standard input.\n");
}

static int parse_sequence(const char *text, uint32_t *sequence)
{
	char *end;
	unsigned long long value;

	errno = 0;
	value = strtoull(text, &end, 10);
	if (errno != 0 || end == text || *end != '\0' ||
	    value > UINT32_MAX)
		return -1;
	*sequence = (uint32_t)value;
	return 0;
}

/*
 * seal_main - create a chained copy of an audit log stream
 * @argc: argument count after the seal subcommand
 * @argv: argument vector after the seal subcommand
 *
 * Returns EXIT_SUCCESS on success, EXIT_FAILURE for chain/output errors,
 * and EXIT_USAGE for invalid command-line arguments.
 */
static int seal_main(int argc, char **argv)
{
	static const struct option options[] = {
		{ "input", required_argument, NULL, 'i' },
		{ "output", required_argument, NULL, 'o' },
		{ "start", required_argument, NULL, 1 },
		{ "no-anchor", no_argument, NULL, 2 },
		{ "sidecar", no_argument, NULL, 3 },
		{ "help", no_argument, NULL, 'h' },
		{ "version", no_argument, NULL, 'V' },
		{ NULL, 0, NULL, 0 }
	};
	const char *input_path = NULL;
	const char *output_path = NULL;
	uint32_t first_sequence = 1;
	int add_anchor = 1;
	int write_sidecar = 0;
	int option;
	FILE *input = stdin;
	FILE *output = stdout;
	struct audit_chain_seal_result result;
	int rc;
	int close_input = 0;
	int close_output = 0;

	while ((option = getopt_long(argc, argv, "hi:o:V", options,
				     NULL)) != -1) {
		switch (option) {
		case 'i':
			input_path = optarg;
			break;
		case 'o':
			output_path = optarg;
			break;
		case 1:
			if (parse_sequence(optarg, &first_sequence) != 0) {
				fprintf(stderr, "auchain: invalid --start "
					"sequence '%s'\n", optarg);
				return 2;
			}
			break;
		case 2:
			add_anchor = 0;
			break;
		case 3:
			write_sidecar = 1;
			break;
		case 'h':
			print_seal_usage(stdout);
			return 0;
		case 'V':
			printf("auchain %s\n", PACKAGE_VERSION);
			return 0;
		default:
			print_seal_usage(stderr);
			return 2;
		}
	}
	if (optind != argc) {
		fprintf(stderr, "auchain: seal does not accept file "
			"arguments; use -i\n");
		return 2;
	}
	if (write_sidecar && output_path == NULL) {
		fprintf(stderr, "auchain: --sidecar requires --output\n");
		return 2;
	}

	if (input_path != NULL) {
		input = fopen(input_path, "r");
		if (input == NULL) {
			fprintf(stderr, "auchain: cannot open %s: %s\n",
				input_path, strerror(errno));
			return 2;
		}
		close_input = 1;
	}
	if (output_path != NULL) {
		output = fopen(output_path, "w");
		if (output == NULL) {
			fprintf(stderr, "auchain: cannot create %s: %s\n",
				output_path, strerror(errno));
			if (close_input)
				fclose(input);
			return 2;
		}
		close_output = 1;
	}

	rc = audit_chain_seal_stream(input, output, first_sequence,
		add_anchor, &result);
	if (close_output) {
		if (fclose(output) != 0 && rc == AUDIT_CHAIN_OK)
			rc = AUDIT_CHAIN_E_IO;
	} else if (fflush(output) != 0) {
		rc = AUDIT_CHAIN_E_IO;
	}
	if (close_input)
		fclose(input);

	if (rc == AUDIT_CHAIN_OK && write_sidecar)
		rc = audit_chain_write_sidecar(output_path, &result);

	if (rc != AUDIT_CHAIN_OK) {
		fprintf(stderr, "auchain: sealing failed: %s\n",
			audit_chain_strerror(rc));
		return rc == AUDIT_CHAIN_E_IO ? 2 : 1;
	}

	fprintf(stderr,
		"auchain: sealed %" PRIu64 " record(s), sequence %u..%u, "
		"head=%s%s\n", result.records, result.first_seq,
		result.last_seq,
		result.head_hex[0] ? result.head_hex : "<empty>",
		add_anchor ? " with terminal anchor" : "");
	return 0;
}

/*
 * verify_one - verify one input path or standard input
 * @path: file path, or NULL for stdin
 * @options: verification options
 *
 * Returns 0 when valid, 1 for a chain integrity failure, and 2 for an I/O or
 * usage-related failure.
 */
static int verify_one(const char *path,
		const struct audit_chain_verify_options *options)
{
	struct audit_chain_report report;
	int rc;
	const char *display = path != NULL ? path : "stdin";

	if (path != NULL)
		rc = audit_chain_verify_file(path, options, &report);
	else {
		struct audit_chain_verify_options stdin_options = *options;

		stdin_options.no_default_sidecar = 1;
		stdin_options.sidecar_path = NULL;
		rc = audit_chain_verify_stream(stdin, "stdin",
			&stdin_options, &report);
	}

	if (rc == AUDIT_CHAIN_OK) {
		if (!report.chained) {
			printf("UNCHAINED: %s: legacy audit log without "
				"chain records\n", display);
			return 0;
		}
		printf("OK: %s: %lu record(s), %lu anchor(s), sequences "
			"%u..%u, head=%s, verification=%.3f ms%s\n",
			display, report.records, report.anchors,
			report.first_seq, report.last_seq, report.head_hex,
			report.elapsed_seconds * 1000.0,
			report.sidecar_used ? " (sidecar anchor)" : "");
		return 0;
	}

	fprintf(stderr, "FAIL: %s: %s\n", display,
		audit_chain_strerror(rc));
	audit_chain_finding_print(&report.finding, stderr);
	return rc == AUDIT_CHAIN_E_IO ||
	       rc == AUDIT_CHAIN_E_INVALID_ARG ? 2 : 1;
}

/*
 * verify_main - verify chain records in one or more logs
 * @argc: argument count after the verify subcommand
 * @argv: argument vector after the verify subcommand
 *
 * Returns the worst exit status from all requested inputs.
 */
static int verify_main(int argc, char **argv)
{
	static const struct option options[] = {
		{ "no-anchor", no_argument, NULL, 1 },
		{ "allow-unchained", no_argument, NULL, 2 },
		{ "start", required_argument, NULL, 3 },
		{ "sidecar", required_argument, NULL, 4 },
		{ "no-sidecar", no_argument, NULL, 5 },
		{ "help", no_argument, NULL, 'h' },
		{ "version", no_argument, NULL, 'V' },
		{ NULL, 0, NULL, 0 }
	};
	struct audit_chain_verify_options verify_options = {
		.require_anchor = 1,
		.allow_unchained = 0,
		.first_seq_set = 0,
		.first_seq = 1,
		.sidecar_path = NULL,
		.no_default_sidecar = 0
	};
	int option;
	int exit_status = 0;
	int i;

	while ((option = getopt_long(argc, argv, "hV", options,
				     NULL)) != -1) {
		switch (option) {
		case 1:
			verify_options.require_anchor = 0;
			break;
		case 2:
			verify_options.allow_unchained = 1;
			break;
		case 3:
			if (parse_sequence(optarg,
					&verify_options.first_seq) != 0) {
				fprintf(stderr, "auchain: invalid --start "
					"sequence '%s'\n", optarg);
				return 2;
			}
			verify_options.first_seq_set = 1;
			break;
		case 4:
			verify_options.sidecar_path = optarg;
			break;
		case 5:
			verify_options.no_default_sidecar = 1;
			break;
		case 'h':
			print_verify_usage(stdout);
			return 0;
		case 'V':
			printf("auchain %s\n", PACKAGE_VERSION);
			return 0;
		default:
			print_verify_usage(stderr);
			return 2;
		}
	}

	if (optind == argc)
		return verify_one(NULL, &verify_options);

	for (i = optind; i < argc; i++) {
		int status = verify_one(argv[i], &verify_options);

		if (status > exit_status)
			exit_status = status;
	}
	return exit_status;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		print_general_usage(stderr);
		return 2;
	}
	if (strcmp(argv[1], "seal") == 0)
		return seal_main(argc - 1, argv + 1);
	if (strcmp(argv[1], "verify") == 0 ||
	    strcmp(argv[1], "check") == 0)
		return verify_main(argc - 1, argv + 1);
	if (strcmp(argv[1], "--help") == 0 ||
	    strcmp(argv[1], "-h") == 0) {
		print_general_usage(stdout);
		return 0;
	}
	if (strcmp(argv[1], "--version") == 0 ||
	    strcmp(argv[1], "-V") == 0) {
		printf("auchain %s\n", PACKAGE_VERSION);
		return 0;
	}
	if (argv[1][0] == '-') {
		fprintf(stderr, "auchain: unknown option '%s'\n", argv[1]);
		print_general_usage(stderr);
		return 2;
	}

	/* Allow "auchain /var/log/audit/audit.log" as verify shorthand. */
	return verify_main(argc, argv);
}

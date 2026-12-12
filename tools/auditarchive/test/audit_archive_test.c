/* audit_archive_test.c -- unit and concurrency tests for audit archive */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "audit_archive.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <pthread.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

struct count_context {
	int events;
	size_t records;
	uint64_t *serials;
};

static void make_temp_directory(char *path, size_t size)
{
	int written = snprintf(path, size, "/tmp/aa-archive-test-XXXXXX");

	assert(written > 0 && (size_t)written < size);
	assert(mkdtemp(path) != NULL);
}

static int count_emit(const struct aa_event *event, void *cookie)
{
	struct count_context *context = cookie;

	context->events++;
	context->records += event->records;
	if (context->serials != NULL)
		context->serials[context->events - 1] = event->serial;
	return 0;
}

static void test_sha256_known_vector(void)
{
	char hex[AA_SHA256_HEX + 1];

	aa_sha256_hex("abc", 3, hex);
	assert(strcmp(hex,
		      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
}

static void test_append_rotate_search_compact(void)
{
	char directory[PATH_MAX];
	struct aa_config config;
	struct aa_store store;
	struct aa_append_stats stats;
	struct aa_search_result result;
	struct aa_verify_result verify;
	struct aa_match_filter filter;
	struct count_context context;

	make_temp_directory(directory, sizeof(directory));
	aa_config_init(&config);
	config.directory = strdup(directory);
	config.batch_events = 32;
	assert(config.directory != NULL);
	assert(aa_store_open(&store, &config) == AA_OK);

	memset(&stats, 0, sizeof(stats));
	assert(aa_append_synthetic(&store, 100, 1, 1700000000ULL, 0,
				   &stats) == AA_OK);
	assert(stats.events == 100);
	memset(&context, 0, sizeof(context));
	assert(aa_search(&store, NULL, &result, count_emit, &context) ==
	       AA_OK);
	assert(result.events == 100);
	assert(result.matched == 100);
	assert(context.events == 100);

	memset(&filter, 0, sizeof(filter));
	filter.has_serial = 1;
	filter.serial = 42;
	memset(&context, 0, sizeof(context));
	assert(aa_search(&store, &filter, &result, count_emit, &context) ==
	       AA_OK);
	assert(result.matched == 1);
	assert(context.events == 1);
	assert(context.records == 1);

	assert(aa_rotate(&store, &stats) == AA_OK);
	assert(stats.segments_sealed == 1);

	config.strict_sequence = 1;
	config.max_gap_seconds = 100000;
	assert(aa_verify(&store, &config, &verify) == AA_OK);
	assert(verify.segments == 1);
	assert(verify.events == 100);
	assert(verify.gaps == 0);
	assert(verify.corrupt == 0);

	assert(aa_compact(&store, 1000, 6, &stats) == AA_OK);
	assert(stats.compressed == 1);
	assert(aa_verify(&store, &config, &verify) == AA_OK);
	assert(verify.corrupt == 0);

	filter.serial = 99;
	memset(&context, 0, sizeof(context));
	assert(aa_search(&store, &filter, &result, count_emit, &context) ==
	       AA_OK);
	assert(result.matched == 1);
	assert(context.events == 1);

	aa_store_close(&store);
	aa_config_free(&config);
}

static void test_multiline_event_is_complete(void)
{
	char directory[PATH_MAX], input_path[PATH_MAX + 16];
	struct aa_config config;
	struct aa_store store;
	struct aa_append_stats stats;
	struct aa_search_result result;
	struct aa_match_filter filter;
	struct count_context context;
	FILE *input;

	make_temp_directory(directory, sizeof(directory));
	snprintf(input_path, sizeof(input_path), "%s/input.log", directory);
	input = fopen(input_path, "w");
	assert(input != NULL);
	fprintf(input,
		"type=SYSCALL msg=audit(1700000000.001:777) pid=1 "
		"key=\"multi\" res=success\n");
	fprintf(input,
		"type=PATH msg=audit(1700000000.001:777) name=\"/etc/shadow\"\n");
	assert(fclose(input) == 0);

	aa_config_init(&config);
	config.directory = strdup(directory);
	assert(aa_store_open(&store, &config) == AA_OK);
	memset(&stats, 0, sizeof(stats));
	assert(aa_append_file(&store, input_path, &stats) == AA_OK);
	assert(stats.lines == 2);
	assert(stats.events == 1);
	assert(aa_rotate(&store, &stats) == AA_OK);

	memset(&filter, 0, sizeof(filter));
	filter.grep = "/etc/shadow";
	memset(&context, 0, sizeof(context));
	assert(aa_search(&store, &filter, &result, count_emit, &context) ==
	       AA_OK);
	assert(result.matched == 1);
	assert(context.events == 1);
	assert(context.records == 2);

	aa_store_close(&store);
	aa_config_free(&config);
}

struct worker_argument {
	struct aa_store *store;
	unsigned int thread_id;
};

static void *concurrent_worker(void *argument)
{
	struct worker_argument *worker = argument;
	struct aa_append_stats stats;
	uint64_t serial_start = 10000ULL +
				(uint64_t)worker->thread_id * 10000ULL + 1;

	memset(&stats, 0, sizeof(stats));
	assert(aa_append_synthetic(worker->store, 500, serial_start,
				   1700010000ULL, 0, &stats) == AA_OK);
	assert(stats.events == 500);
	return NULL;
}

static int compare_uint64(const void *left, const void *right)
{
	uint64_t a = *(const uint64_t *)left;
	uint64_t b = *(const uint64_t *)right;

	if (a < b)
		return -1;
	if (a > b)
		return 1;
	return 0;
}

static void test_concurrent_append_has_no_loss_or_duplicates(void)
{
	char directory[PATH_MAX];
	struct aa_config config;
	struct aa_store store;
	struct aa_append_stats stats;
	struct aa_search_result result;
	struct count_context context;
	pthread_t threads[16];
	struct worker_argument arguments[16];
	uint64_t serials[16 * 500];
	unsigned int i;

	make_temp_directory(directory, sizeof(directory));
	aa_config_init(&config);
	config.directory = strdup(directory);
	config.batch_events = 64;
	assert(aa_store_open(&store, &config) == AA_OK);
	for (i = 0; i < 16; i++) {
		arguments[i].store = &store;
		arguments[i].thread_id = i;
		assert(pthread_create(&threads[i], NULL, concurrent_worker,
				      &arguments[i]) == 0);
	}
	for (i = 0; i < 16; i++)
		assert(pthread_join(threads[i], NULL) == 0);
	memset(&stats, 0, sizeof(stats));
	assert(aa_rotate(&store, &stats) == AA_OK);

	memset(&context, 0, sizeof(context));
	context.serials = serials;
	assert(aa_search(&store, NULL, &result, count_emit, &context) ==
	       AA_OK);
	assert(result.events == 8000);
	assert(result.matched == 8000);
	assert(result.malformed == 0);
	assert(context.events == 8000);
	qsort(serials, 8000, sizeof(serials[0]), compare_uint64);
	for (i = 1; i < 8000; i++)
		assert(serials[i] > serials[i - 1]);
	assert(serials[0] == 10001);
	assert(serials[7999] == 160500);

	aa_store_close(&store);
	aa_config_free(&config);
}

static void test_gap_and_checksum_detection(void)
{
	char directory[PATH_MAX], path[PATH_MAX];
	struct aa_config config;
	struct aa_store store;
	struct aa_append_stats stats;
	struct aa_verify_result verify;
	int fd;
	unsigned char original, flipped;

	make_temp_directory(directory, sizeof(directory));
	aa_config_init(&config);
	config.directory = strdup(directory);
	assert(aa_store_open(&store, &config) == AA_OK);
	memset(&stats, 0, sizeof(stats));
	assert(aa_append_synthetic(&store, 5, 1, 1700000000ULL, 0,
				   &stats) == AA_OK);
	assert(aa_rotate(&store, &stats) == AA_OK);
	assert(aa_append_synthetic(&store, 5, 20, 1700000100ULL, 0,
				   &stats) == AA_OK);
	assert(aa_rotate(&store, &stats) == AA_OK);
	store.config.strict_sequence = 1;
	assert(aa_verify(&store, &store.config, &verify) == AA_ERR_GAP);
	assert(verify.gaps > 0);
	aa_store_close(&store);
	aa_config_free(&config);

	make_temp_directory(directory, sizeof(directory));
	aa_config_init(&config);
	config.directory = strdup(directory);
	assert(aa_store_open(&store, &config) == AA_OK);
	memset(&stats, 0, sizeof(stats));
	assert(aa_append_synthetic(&store, 10, 1, 1700000000ULL, 0,
				   &stats) == AA_OK);
	assert(aa_rotate(&store, &stats) == AA_OK);
	assert(store.index.count == 1);
	assert(aa_build_path(path, sizeof(path), directory,
			    store.index.segments[0]->name) == AA_OK);
	fd = open(path, O_RDWR);
	assert(fd >= 0);
	assert(pread(fd, &original, 1, 100) == 1);
	flipped = (unsigned char)(original ^ 0x01);
	assert(pwrite(fd, &flipped, 1, 100) == 1);
	assert(close(fd) == 0);
	assert(aa_verify(&store, &store.config, &verify) ==
	       AA_ERR_CHECKSUM);
	assert(verify.corrupt > 0);
	aa_store_close(&store);
	aa_config_free(&config);
}

static void test_storage_limit_degrades_without_losing_new_events(void)
{
	char directory[PATH_MAX];
	struct aa_config config;
	struct aa_store store;
	struct aa_append_stats stats;
	struct aa_search_result result;
	struct aa_match_filter filter;
	struct count_context context;
	struct aa_verify_result verify;

	make_temp_directory(directory, sizeof(directory));
	aa_config_init(&config);
	config.directory = strdup(directory);
	config.segment_bytes = 1;
	config.max_bytes = 3000;
	config.compress_level = 6;
	config.batch_events = 32;
	assert(aa_store_open(&store, &config) == AA_OK);
	memset(&stats, 0, sizeof(stats));
	assert(aa_append_synthetic(&store, 300, 1, 1700000000ULL, 100,
				   &stats) == AA_OK);
	assert(stats.segments_sealed == 10);
	assert(aa_enforce_limit(&store, &stats) == AA_OK);
	assert(stats.degraded);
	assert(stats.compressed > 0 || stats.evicted > 0);

	memset(&filter, 0, sizeof(filter));
	filter.has_serial = 1;
	filter.serial = 300;
	memset(&context, 0, sizeof(context));
	assert(aa_search(&store, &filter, &result, count_emit, &context) ==
	       AA_OK);
	assert(result.matched == 1);
	assert(context.events == 1);
	assert(aa_verify(&store, &store.config, &verify) == AA_OK);
	assert(verify.corrupt == 0);

	aa_store_close(&store);
	aa_config_free(&config);
}

int main(void)
{
	test_sha256_known_vector();
	test_append_rotate_search_compact();
	test_multiline_event_is_complete();
	test_concurrent_append_has_no_loss_or_duplicates();
	test_gap_and_checksum_detection();
	test_storage_limit_degrades_without_losing_new_events();
	printf("audit-archive tests passed\n");
	return 0;
}

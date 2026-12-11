/*
 * auditchain_test.c - unit and concurrency tests for auditchain core.
 */

#include "../auditchain.h"

#include <assert.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CONCURRENT_THREADS 8
#define CONCURRENT_EVENTS 25

struct concurrent_worker_args {
	const char *path;
	int thread_id;
	int rc;
};

static int copy_file(const char *source, const char *target);

static void test_sha256_vectors(void)
{
	char hex[AC_SHA256_HEX_SIZE];

	{
		uint8_t digest[AC_SHA256_DIGEST_SIZE];

		ac_sha256_hash("", 0, digest);
		ac_sha256_hex(digest, hex);
		assert(strcmp(hex,
			"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
		ac_sha256_hash("abc", 3, digest);
		ac_sha256_hex(digest, hex);
		assert(strcmp(hex,
			"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
		ac_sha256_hash("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
			56, digest);
		ac_sha256_hex(digest, hex);
		assert(strcmp(hex,
			"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);
	}
}

static void test_record_codec_tamper(void)
{
	struct ac_record record;
	struct ac_record decoded;
	uint8_t expected_hash[AC_SHA256_DIGEST_SIZE];
	uint8_t *frame = NULL;
	size_t frame_length = 0;
	uint8_t *bad_frame;
	int rc;

	ac_record_init(&record);
	ac_record_init(&decoded);
	record.flags = AC_RECORD_BACKFILL;
	record.sequence = 42;
	record.node = strdup("node-alpha");
	record.source_node = strdup("node-alpha");
	record.source_sequence = 42;
	record.time_seconds = 1700000000ULL;
	record.time_milliseconds = 123;
	record.event_id = strdup("1700000000.123:42");
	record.payload = malloc(1000);
	record.payload_length = 1000;
	assert(record.node != NULL && record.source_node != NULL &&
		record.event_id != NULL && record.payload != NULL);
	memset(record.payload, 'Z', 1000);
	memset(record.previous_hash, 0x5a, sizeof(record.previous_hash));

	rc = ac_record_compute_hash(&record, expected_hash);
	assert(rc == AC_OK);
	rc = ac_record_encode_frame(&record, &frame, &frame_length);
	assert(rc == AC_OK && frame != NULL && frame_length > 1000);
	rc = ac_record_decode_frame(frame, frame_length, &decoded);
	assert(rc == AC_OK);
	assert(decoded.sequence == 42);
	assert(decoded.flags == AC_RECORD_BACKFILL);
	assert(strcmp(decoded.node, "node-alpha") == 0);
	assert(strcmp(decoded.event_id, "1700000000.123:42") == 0);
	assert(decoded.payload_length == 1000);
	assert(memcmp(decoded.payload, record.payload, 1000) == 0);
	assert(memcmp(decoded.record_hash, expected_hash,
		AC_SHA256_DIGEST_SIZE) == 0);
	ac_record_clear(&decoded);

	bad_frame = malloc(frame_length);
	assert(bad_frame != NULL);
	memcpy(bad_frame, frame, frame_length);
	bad_frame[frame_length - 40] ^= 0x01;
	rc = ac_record_decode_frame(bad_frame, frame_length, &decoded);
	assert(rc == AC_ERR_HASH);
	free(bad_frame);
	free(frame);
	ac_record_clear(&record);
}

static void make_events(struct ac_event_input *inputs,
	uint8_t payloads[][128], char ids[][64], size_t count,
	uint64_t base_time)
{
	size_t i;

	for (i = 0; i < count; i++) {
		snprintf((char *)payloads[i], 128,
			"type=SYSCALL msg=audit(%llu.%03u:%llu) event=%zu",
			(unsigned long long)(base_time + i),
			(uint32_t)(i % 1000U),
			(unsigned long long)(1000 + i), i);
		snprintf(ids[i], 64, "%llu.%03u:%llu",
			(unsigned long long)(base_time + i),
			(uint32_t)(i % 1000U),
			(unsigned long long)(1000 + i));
		inputs[i].payload = payloads[i];
		inputs[i].payload_length = strlen((char *)payloads[i]);
		inputs[i].time_seconds = base_time + i;
		inputs[i].time_milliseconds = (uint32_t)(i % 1000U);
		inputs[i].event_id = ids[i];
		inputs[i].flags = 0;
	}
}

static void test_chain_append_and_tamper(const char *directory)
{
	char chain_path[256];
	char bad_path[256];
	struct ac_event_input inputs[8];
	uint8_t payloads[8][128];
	char ids[8][64];
	struct ac_chain_report report;
	struct stat st;
	int fd;
	uint8_t zero = 0;
	int rc;

	snprintf(chain_path, sizeof(chain_path), "%s/node.chain", directory);
	make_events(inputs, payloads, ids, 5, 1700000000ULL);
	rc = ac_chain_append_events(chain_path, "node-alpha", inputs, 5, 0,
		&report);
	assert(rc == AC_OK);
	assert(report.record_count == 5);
	assert(report.last_sequence == 5);

	make_events(inputs, payloads, ids, 3, 1700000100ULL);
	rc = ac_chain_append_events(chain_path, "node-alpha", inputs, 3,
		AC_RECORD_BACKFILL, &report);
	assert(rc == AC_OK);
	assert(report.record_count == 8);
	assert(report.last_sequence == 8);
	assert((report.flags & AC_RECORD_BACKFILL) != 0);

	rc = ac_chain_verify_path(chain_path, &report);
	assert(rc == AC_OK && report.record_count == 8);

	snprintf(bad_path, sizeof(bad_path), "%s/bad.chain", directory);
	assert(copy_file(chain_path, bad_path) == 0);
	assert(stat(bad_path, &st) == 0);
	fd = open(bad_path, O_RDWR);
	assert(fd >= 0);
	assert(pwrite(fd, &zero, 1, st.st_size - 40) == 1);
	assert(close(fd) == 0);
	rc = ac_chain_verify_path(bad_path, &report);
	assert(rc == AC_ERR_HASH);
}

static int copy_file(const char *source, const char *target)
{
	int in = open(source, O_RDONLY);
	int out = open(target, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	char buffer[4096];
	ssize_t count;

	if (in < 0 || out < 0)
		return -1;
	while ((count = read(in, buffer, sizeof(buffer))) > 0) {
		if (write(out, buffer, (size_t)count) != count)
			return -1;
	}
	close(in);
	if (close(out) != 0)
		return -1;
	return count < 0 ? -1 : 0;
}

static void test_merge_coverage(const char *directory)
{
	const char *sources[3];
	char paths[3][256];
	char merged[256];
	struct ac_event_input inputs[16];
	uint8_t payloads[16][128];
	char ids[16][64];
	struct ac_merge_report merge_report;
	struct ac_coverage_report coverage;
	int rc;

	snprintf(paths[0], sizeof(paths[0]), "%s/a.chain", directory);
	snprintf(paths[1], sizeof(paths[1]), "%s/b.chain", directory);
	snprintf(paths[2], sizeof(paths[2]), "%s/c.chain", directory);
	sources[0] = paths[0];
	sources[1] = paths[1];
	sources[2] = paths[2];

	make_events(inputs, payloads, ids, 10, 1700000000ULL);
	rc = ac_chain_append_events(paths[0], "node-a", inputs, 10, 0, NULL);
	assert(rc == AC_OK);
	make_events(inputs, payloads, ids, 7, 1700000100ULL);
	rc = ac_chain_append_events(paths[1], "node-b", inputs, 7, 0, NULL);
	assert(rc == AC_OK);
	make_events(inputs, payloads, ids, 5, 1700000200ULL);
	rc = ac_chain_append_events(paths[2], "node-c", inputs, 5, 0, NULL);
	assert(rc == AC_OK);

	snprintf(merged, sizeof(merged), "%s/merged.chain", directory);
	rc = ac_merge_paths(sources, 3, merged, &merge_report);
	assert(rc == AC_OK);
	assert(merge_report.record_count == 22);
	assert(merge_report.output.last_sequence == 22);

	rc = ac_verify_coverage(merged, sources, 3, &coverage);
	assert(rc == AC_OK);
	assert(coverage.source_records == 22);
	assert(coverage.matched_records == 22);
}

static void *concurrent_worker(void *argument)
{
	struct concurrent_worker_args *args = argument;
	struct ac_event_input inputs[CONCURRENT_EVENTS];
	uint8_t payloads[CONCURRENT_EVENTS][96];
	char ids[CONCURRENT_EVENTS][64];
	size_t i;

	for (i = 0; i < CONCURRENT_EVENTS; i++) {
		snprintf((char *)payloads[i], sizeof(payloads[i]),
			"concurrent thread=%d event=%zu", args->thread_id, i);
		snprintf(ids[i], sizeof(ids[i]), "conc-%d-%zu",
			args->thread_id, i);
		inputs[i].payload = payloads[i];
		inputs[i].payload_length = strlen((char *)payloads[i]);
		inputs[i].time_seconds = 1700000000ULL + args->thread_id;
		inputs[i].time_milliseconds = (uint32_t)i;
		inputs[i].event_id = ids[i];
		inputs[i].flags = 0;
	}
	args->rc = ac_chain_append_events(args->path, "concurrent",
		inputs, CONCURRENT_EVENTS, 0, NULL);
	return NULL;
}

static void test_concurrent_writers(const char *directory)
{
	char chain_path[256];
	pthread_t threads[CONCURRENT_THREADS];
	struct concurrent_worker_args args[CONCURRENT_THREADS];
	struct ac_chain_report report;
	struct ac_record *records = NULL;
	size_t count = 0;
	size_t i;
	int rc;

	snprintf(chain_path, sizeof(chain_path), "%s/concurrent.chain",
		directory);
	for (i = 0; i < CONCURRENT_THREADS; i++) {
		args[i].path = chain_path;
		args[i].thread_id = (int)i;
		args[i].rc = AC_OK;
		assert(pthread_create(&threads[i], NULL, concurrent_worker,
			&args[i]) == 0);
	}
	for (i = 0; i < CONCURRENT_THREADS; i++) {
		assert(pthread_join(threads[i], NULL) == 0);
		assert(args[i].rc == AC_OK);
	}
	rc = ac_chain_verify_path(chain_path, &report);
	assert(rc == AC_OK);
	assert(report.record_count ==
		(uint64_t)CONCURRENT_THREADS * CONCURRENT_EVENTS);
	assert(report.last_sequence == report.record_count);

	rc = ac_chain_load_path(chain_path, &records, &count, &report);
	assert(rc == AC_OK && count == report.record_count);
	for (i = 0; i < count; i++) {
		assert(records[i].sequence == (uint64_t)(i + 1));
		assert(strcmp(records[i].node, "concurrent") == 0);
	}
	for (i = 0; i < count; i++)
		ac_record_clear(&records[i]);
	free(records);
}

static void test_audit_timestamp_parser(void)
{
	const char line[] = "type=SYSCALL msg=audit(1451781471.394:194435): "
		"arch=c000003e syscall=23";
	uint64_t seconds = 0;
	uint32_t milliseconds = 0;
	char event_id[256];
	int rc;

	rc = ac_parse_audit_timestamp(line, sizeof(line) - 1, &seconds,
		&milliseconds, event_id, sizeof(event_id));
	assert(rc == AC_OK);
	assert(seconds == 1451781471ULL);
	assert(milliseconds == 394U);
	assert(strcmp(event_id, "1451781471.394:194435") == 0);
}

int main(void)
{
	char directory_template[] = "/tmp/auditchain-test-XXXXXX";
	char *directory;

	directory = mkdtemp(directory_template);
	assert(directory != NULL);
	test_sha256_vectors();
	test_record_codec_tamper();
	test_audit_timestamp_parser();
	test_chain_append_and_tamper(directory);
	test_merge_coverage(directory);
	test_concurrent_writers(directory);

	printf("auditchain unit tests passed (directory=%s)\n", directory);
	return 0;
}

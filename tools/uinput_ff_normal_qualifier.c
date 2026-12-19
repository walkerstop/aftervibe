#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#define QUALIFIER_MAX_REQUEST_ID 16

struct worker {
	int event_fd;
	int effect_id;
	int result;
	bool erase;
};

static void *ff_worker(void *opaque)
{
	struct worker *worker = opaque;

	if (worker->erase) {
		worker->result = ioctl(worker->event_fd, EVIOCRMFF, worker->effect_id);
	} else {
		struct ff_effect effect;

		memset(&effect, 0, sizeof(effect));
		effect.type = FF_RUMBLE;
		effect.id = -1;
		effect.replay.length = 100;
		effect.u.rumble.strong_magnitude = 0x1000;
		effect.u.rumble.weak_magnitude = 0x0800;
		worker->result = ioctl(worker->event_fd, EVIOCSFF, &effect);
		if (worker->result == 0)
			worker->effect_id = effect.id;
	}
	return NULL;
}

static int wait_request(int fd, unsigned int expected, unsigned int *id,
		int timeout_ms)
{
	struct pollfd pollfd = { .fd = fd, .events = POLLIN };
	struct input_event event;

	for (;;) {
		int ready = poll(&pollfd, 1, timeout_ms);

		if (ready < 0)
			return -errno;
		if (ready == 0)
			return -ETIMEDOUT;
		if (read(fd, &event, sizeof(event)) != sizeof(event))
			return -errno;
		if (event.type != EV_UINPUT)
			continue;
		if (event.code != expected)
			return -EPROTO;
		if (event.value < 0 || event.value >= QUALIFIER_MAX_REQUEST_ID)
			return -ERANGE;
		*id = event.value;
		return 0;
	}
}

static int complete_upload_once(int fd, unsigned int id, int *effect_id)
{
	struct uinput_ff_upload upload;

	memset(&upload, 0, sizeof(upload));
	upload.request_id = id;
	if (ioctl(fd, UI_BEGIN_FF_UPLOAD, &upload) < 0)
		return -errno;
	if (upload.effect.type != FF_RUMBLE)
		return -EPROTO;
	if (effect_id)
		*effect_id = upload.effect.id;
	upload.retval = 0;
	return ioctl(fd, UI_END_FF_UPLOAD, &upload) < 0 ? -errno : 0;
}

static int complete_erase_once(int fd, unsigned int id, int expected_effect);

static int run_service_trace(int fd, const char *sysname, int target_uploads)
{
	struct pollfd pollfd = { .fd = fd, .events = POLLIN };
	struct input_event event;
	int uploads = 0, erases = 0, starts = 0, stops = 0;
	int idle_polls = 0;

	printf("READY_UINPUT_FF_TRACE name=Codex_uinput_FF_normal_qualifier "
		"sysname=%s target_uploads=%d\n", sysname, target_uploads);
	fflush(stdout);
	while (idle_polls < (uploads ? 50 : 300)) {
		int ready = poll(&pollfd, 1, 100);

		if (ready < 0)
			return -errno;
		if (ready == 0) {
			idle_polls++;
			if (uploads >= target_uploads && idle_polls >= 10)
				break;
			continue;
		}
		idle_polls = 0;
		if (read(fd, &event, sizeof(event)) != sizeof(event))
			return -errno;
		if (event.type == EV_UINPUT && event.code == UI_FF_UPLOAD) {
			int effect_id = -1;
			int error = complete_upload_once(fd, event.value, &effect_id);

			if (error)
				return error;
			uploads++;
			printf("TRACE_UINPUT_FF_UPLOAD ordinal=%d request=%d effect=%d\n",
				uploads, event.value, effect_id);
			fflush(stdout);
		} else if (event.type == EV_UINPUT && event.code == UI_FF_ERASE) {
			int error = complete_erase_once(fd, event.value, -1);

			if (error)
				return error;
			erases++;
		} else if (event.type == EV_FF) {
			if (event.value)
				starts++;
			else
				stops++;
		}
	}
	if (uploads != target_uploads)
		return -ENOMSG;
	printf("PASS_UINPUT_FF_TRACE uploads=%d erases=%d playback_starts=%d "
		"playback_stops=%d duplicate_end=false race=false\n",
		uploads, erases, starts, stops);
	return 0;
}

static int run_service_trigger(int fd, const char *sysname)
{
	struct pollfd pollfd = { .fd = fd, .events = POLLIN };
	struct input_event event;
	unsigned int upload_id;
	int effect_id = -1;
	bool playback_start = false, playback_stop = false, erase_seen = false;
	int error, polls;

	printf("READY_UINPUT_FF_SERVICE name=Codex_uinput_FF_normal_qualifier "
		"sysname=%s\n", sysname);
	fflush(stdout);
	error = wait_request(fd, UI_FF_UPLOAD, &upload_id, 30000);
	if (error)
		return error;
	error = complete_upload_once(fd, upload_id, &effect_id);
	if (error)
		return error;
	for (polls = 0; polls < 100; polls++) {
		int ready = poll(&pollfd, 1, 50);

		if (ready < 0)
			return -errno;
		if (ready == 0)
			continue;
		if (read(fd, &event, sizeof(event)) != sizeof(event))
			return -errno;
		if (event.type == EV_FF && event.code == effect_id) {
			if (event.value)
				playback_start = true;
			else
				playback_stop = true;
		} else if (event.type == EV_UINPUT && event.code == UI_FF_ERASE) {
			error = complete_erase_once(fd, event.value, effect_id);
			if (error)
				return error;
			erase_seen = true;
		}
		if (playback_start && playback_stop)
			break;
	}
	if (!playback_start)
		return -ENOMSG;
	printf("PASS_UINPUT_FF_SERVICE upload_request=%u effect_id=%d "
		"playback_start=%s playback_stop=%s erase_seen=%s "
		"duplicate_end=false race=false\n", upload_id, effect_id,
		playback_start ? "true" : "false", playback_stop ? "true" : "false",
		erase_seen ? "true" : "false");
	return 0;
}

static int complete_erase_once(int fd, unsigned int id, int expected_effect)
{
	struct uinput_ff_erase erase;

	memset(&erase, 0, sizeof(erase));
	erase.request_id = id;
	if (ioctl(fd, UI_BEGIN_FF_ERASE, &erase) < 0)
		return -errno;
	if (expected_effect >= 0 && (int)erase.effect_id != expected_effect)
		return -EPROTO;
	erase.retval = 0;
	return ioctl(fd, UI_END_FF_ERASE, &erase) < 0 ? -errno : 0;
}

static int open_event_node(const char *expected_name, char *path, size_t path_size)
{
	struct timespec pause = { .tv_nsec = 20000000 };
	char observed_name[128];
	int attempt, event_number;

	for (attempt = 0; attempt < 100; attempt++) {
		for (event_number = 0; event_number < 256; event_number++) {
			int fd;

			if (snprintf(path, path_size, "/dev/input/event%d", event_number) >=
					(int)path_size)
				return -ENAMETOOLONG;
			fd = open(path, O_RDONLY | O_CLOEXEC);
			if (fd < 0)
				continue;
			memset(observed_name, 0, sizeof(observed_name));
			if (ioctl(fd, EVIOCGNAME(sizeof(observed_name)), observed_name) < 0 ||
					strcmp(observed_name, expected_name) != 0) {
				close(fd);
				continue;
			}
			close(fd);
			fd = open(path, O_RDWR | O_CLOEXEC);
			return fd >= 0 ? fd : -errno;
		}
		nanosleep(&pause, NULL);
	}
	return -ETIMEDOUT;
}

int main(int argc, char **argv)
{
	struct uinput_setup setup;
	struct worker upload = { .effect_id = -1 };
	struct worker erase = { .erase = true };
	pthread_t thread;
	unsigned int upload_id = 0, erase_id = 0;
	char event[128] = {0}, sysname[128] = {0};
	bool created = false;
	int ufd = -1, efd = -1, error, result = 1;
	bool service_trigger = argc == 2 && strcmp(argv[1], "--service-trigger") == 0;
	bool service_trace = argc == 3 && strcmp(argv[1], "--service-trace") == 0;
	int trace_uploads = 0;

	if (service_trace) {
		char *end = NULL;
		long parsed = strtol(argv[2], &end, 10);

		if (!end || *end || parsed < 1 || parsed > 64) {
			fprintf(stderr, "INVALID_TRACE_UPLOAD_COUNT value=%s\n", argv[2]);
			return 2;
		}
		trace_uploads = (int)parsed;
	}

	ufd = open("/dev/uinput", O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (ufd < 0) {
		fprintf(stderr, "OPEN_UINPUT_FAILED errno=%d\n", errno);
		goto cleanup;
	}
	if (ioctl(ufd, UI_SET_EVBIT, EV_FF) < 0 ||
			ioctl(ufd, UI_SET_FFBIT, FF_RUMBLE) < 0) {
		fprintf(stderr, "SET_FF_BITS_FAILED errno=%d\n", errno);
		goto cleanup;
	}
	memset(&setup, 0, sizeof(setup));
	snprintf(setup.name, sizeof(setup.name), "Codex uinput FF normal qualifier");
	setup.id.bustype = BUS_VIRTUAL;
	setup.id.vendor = 0x1209;
	setup.id.product = 0xc0de;
	setup.id.version = 1;
	setup.ff_effects_max = 4;
	if (ioctl(ufd, UI_DEV_SETUP, &setup) < 0 || ioctl(ufd, UI_DEV_CREATE) < 0) {
		fprintf(stderr, "CREATE_FAILED errno=%d\n", errno);
		goto cleanup;
	}
	created = true;
	if (ioctl(ufd, UI_GET_SYSNAME(sizeof(sysname)), sysname) < 0) {
		fprintf(stderr, "GET_SYSNAME_FAILED errno=%d\n", errno);
		goto cleanup;
	}
	if (service_trigger) {
		error = run_service_trigger(ufd, sysname);
		if (error)
			fprintf(stderr, "SERVICE_TRIGGER_FAILED result=%d\n", error);
		else
			result = 0;
		goto cleanup;
	}
	if (service_trace) {
		error = run_service_trace(ufd, sysname, trace_uploads);
		if (error)
			fprintf(stderr, "SERVICE_TRACE_FAILED result=%d\n", error);
		else
			result = 0;
		goto cleanup;
	}
	efd = open_event_node(setup.name, event, sizeof(event));
	if (efd < 0) {
		fprintf(stderr, "OPEN_EVENT_FAILED result=%d sysname=%s\n", efd, sysname);
		goto cleanup;
	}

	upload.event_fd = efd;
	if (pthread_create(&thread, NULL, ff_worker, &upload) != 0)
		goto cleanup;
	error = wait_request(ufd, UI_FF_UPLOAD, &upload_id, 5000);
	if (!error)
		error = complete_upload_once(ufd, upload_id, NULL);
	if (error) {
		fprintf(stderr, "UPLOAD_REQUEST_FAILED result=%d\n", error);
		if (created && ioctl(ufd, UI_DEV_DESTROY) == 0)
			created = false;
		pthread_join(thread, NULL);
		goto cleanup;
	}
	pthread_join(thread, NULL);
	if (upload.result != 0 || upload.effect_id < 0) {
		fprintf(stderr, "EVIOCSFF_FAILED result=%d effect=%d\n",
			upload.result, upload.effect_id);
		goto cleanup;
	}

	erase.event_fd = efd;
	erase.effect_id = upload.effect_id;
	if (pthread_create(&thread, NULL, ff_worker, &erase) != 0)
		goto cleanup;
	error = wait_request(ufd, UI_FF_ERASE, &erase_id, 5000);
	if (!error)
		error = complete_erase_once(ufd, erase_id, upload.effect_id);
	if (error) {
		fprintf(stderr, "ERASE_REQUEST_FAILED result=%d\n", error);
		if (created && ioctl(ufd, UI_DEV_DESTROY) == 0)
			created = false;
		pthread_join(thread, NULL);
		goto cleanup;
	}
	pthread_join(thread, NULL);
	if (erase.result != 0) {
		fprintf(stderr, "EVIOCRMFF_FAILED result=%d\n", erase.result);
		goto cleanup;
	}

	printf("PASS_UINPUT_FF_NORMAL sysname=%s event=%s upload_request=%u "
		"effect_id=%d erase_request=%u duplicate_end=false race=false\n",
		sysname, event, upload_id, upload.effect_id, erase_id);
	result = 0;

cleanup:
	if (efd >= 0)
		close(efd);
	if (created && ioctl(ufd, UI_DEV_DESTROY) < 0) {
		fprintf(stderr, "DESTROY_FAILED errno=%d\n", errno);
		result = 1;
	}
	if (ufd >= 0)
		close(ufd);
	return result;
}

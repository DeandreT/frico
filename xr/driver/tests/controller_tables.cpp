// SPDX-License-Identifier: MIT
// Include the public wrapper to construct its private state without loading cameras.
#include "pico4_ctrack.cpp"
#include <unistd.h>

// Capture the wrapper's own diagnostics. The parent checks them without forwarding text.
extern "C" void
u_log(const char *, int, const char *, enum u_logging_level, const char *format, ...)
{
	va_list args;
	va_start(args, format);
	vprintf(format, args);
	va_end(args);
	putchar('\n');
}

int
main(int argc, char **argv)
{
	if (argc != 3 || geteuid() != 1000 || access("/fixture/synthetic", F_OK) != 0) {
		return 2;
	}
	LedModel inert{};
	inert.position.fill(Vec3::Zero());
	inert.normal.fill(Vec3::Zero());
	pico4_ctrack tracker{};
	tracker.log_level = U_LOGGING_INFO;
	tracker.dir = "/usr/share/qcom/pico4/calibration";
	tracker.runner = std::make_unique<Runner>(std::array<Camera, kCameras>{}, inert, inert, nullptr);
	pico4_ctrack_set_unit(&tracker, PICO4_BLEMCU_LEFT, nullptr, argv[1]);
	pico4_ctrack_set_unit(&tracker, PICO4_BLEMCU_RIGHT, nullptr, argv[2]);
}

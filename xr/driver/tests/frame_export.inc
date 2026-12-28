// SPDX-License-Identifier: MIT
// Retain the inherited SDK copy. Convert its fields only after teardown.
static Callback callbacks[3][capacity];
static void pose_fields(double *out, const double *position, vr::HmdQuaternion_t q) {
    memcpy(out, position, 3 * sizeof(double));
    out[3] = q.w;
    out[4] = q.x;
    out[5] = q.y;
    out[6] = q.z;
}
static void export_callbacks(FILE *file) {
    for (unsigned index : {1u, 2u}) {
        auto &s = trace->streams[index];
        assert(s.count == s.completed && s.count <= capacity && s.role == expected_role[index]);
        fprintf(file, "STREAM %u %u %u %u\n", index, s.role, s.count, s.late);
        for (unsigned i = 0; i < s.count; ++i) {
            auto c = callbacks[index][i];
            const auto &sample = s.data[i];
            assert(sample.ns == c.entry);
            const auto &p = sample.pose;
            c.offset = p.poseTimeOffset;
            pose_fields(c.world, p.vecWorldFromDriverTranslation, p.qWorldFromDriverRotation);
            pose_fields(c.head, p.vecDriverFromHeadTranslation, p.qDriverFromHeadRotation);
            pose_fields(c.pose, p.vecPosition, p.qRotation);
            memcpy(c.linear, p.vecVelocity, sizeof(c.linear));
            memcpy(c.angular, p.vecAngularVelocity, sizeof(c.angular));
            memcpy(c.accel, p.vecAcceleration, sizeof(c.accel));
            memcpy(c.alpha, p.vecAngularAcceleration, sizeof(c.alpha));
            static constexpr char digits[] = "0123456789abcdef";
            char line[sizeof(c) * 2 + 1];
            auto bytes = reinterpret_cast<const unsigned char *>(&c);
            for (unsigned j = 0; j < sizeof(c); ++j) {
                line[2 * j] = digits[bytes[j] >> 4];
                line[2 * j + 1] = digits[bytes[j] & 15];
            }
            line[sizeof(c) * 2] = 0;
            fprintf(file, "CB %s\n", line);
        }
    }
}

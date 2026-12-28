// SPDX-License-Identifier: MIT
// Only compare values that the aim relation actually supplies. The real
// origin chain may fill translation even when the controller has none.
    if (r.flags == 25) {
        if (c.state != 1 || c.result != 201 || !r.valid || r.placed || !r.three ||
            !r.sample || r.sample > r.request || r.request - r.sample > 25000000)
            return false;
        const Quat aim(r.aim[3], r.aim[4], r.aim[5], r.aim[6]);
        const Quat sdk(c.pose[3], c.pose[4], c.pose[5], c.pose[6]);
        constexpr double eps = std::numeric_limits<float>::epsilon();
        if (!(std::abs(aim.norm()-1) <= 1e-5 && std::abs(sdk.norm()-1) <= 1e-5 &&
              aim.angularDistance(sdk) <= 16*eps))
            return false;
        const Vec3 world = vector3(c.returned_angular);
        const Vec3 local = aim.normalized().conjugate() * world;
        const double rate_error = (vector3(c.angular) - local).norm();
        if (!world.allFinite() || !(rate_error <= 64*eps*world.norm()))
            return false;
        ++d.orientation;
        d.angular_error = std::max(d.angular_error, rate_error);
        return true;
    }

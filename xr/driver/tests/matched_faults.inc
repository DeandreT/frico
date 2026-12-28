    // Exercise both independent conversion checks through the real SDK record.
    {
        Delivery probe;
        auto event = clean.calls[0][180];
        auto &r = event.selected.row;
        auto &cb = event.cb;
        r.placed = 0;
        r.flags = 25;
        assert(vector3(cb.angular).norm() > 1e-4);
        cb.pose[0] = cb.linear[0] = NAN;
        auto good = [&] { return check_callback(cb, event.selected, origin, arms, probe); };
        assert(good());
        auto original = cb;
        cb.pose[4] += .01;
        assert(!good());
        cb = original;
        cb.angular[0] += .01;
        assert(!good());
        cb = original;
        cb.result = r.result = 200;
        assert(!good());
        puts("Orientation-only quaternion, local angular rate and result faults rejected");
    }

# HMA UID filter (test version)

A small Zygisk module. It hides from each app the UIDs of the apps HMA hides from it,
for `getpriority`, `setpriority`, `ioprio_get` and `ioprio_set` queries by user.

The HMA-OSS build from this branch writes the lists to
`/data/misc/hide_my_applist_*/uid_filter/`. The module applies them when an app starts,
including its isolated processes. Those are matched by package name, and log
`isolated uid ...` under the `HMA-UidFilter` tag.

Install both zips, reboot, and force stop a target app after changing what is hidden from it.
Disable this module in your root manager to turn UID filtering off.

Limits:
- No manager switch yet.
- WebView renderer processes are not filtered.
- At most 1500 hidden UIDs per app.

Test on a PC: `g++ -std=c++17 tests/filter_test.cpp -o /tmp/filter_test && /tmp/filter_test`

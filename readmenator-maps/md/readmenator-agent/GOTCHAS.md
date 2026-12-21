# Gotchas

## God Nodes (high connectivity)

These files have the most connections. Changes here have high blast radius.

- `cJSON.h` (score: 30.00, imported by 1 files)
- `c2/server.py` (score: 27.30, imported by 11 files)
- `aes.h` (score: 22.10, imported by 1 files)
- `include/beacon_common.h` (score: 20.30, imported by 6 files)
- `include/cJSON.c` (score: 16.50)
- `beacons/v4/beacon.c` (score: 16.30)
- `include/config_py.py` (score: 16.30, imported by 8 files)
- `bof/include/syscalls.h` (score: 15.90, imported by 6 files)
- `beacon.h` (score: 15.30, imported by 1 files)
- `cJSON.c` (score: 14.50)

## Blast Radius (change impact)

Editing these files can break the listed number of dependents. Run their tests after any change.

- `include/config_py.py` -- 8 direct, 14 total dependents
- `include/config.h` -- 6 direct, 12 total dependents
- `c2/server.py` -- 11 direct, 11 total dependents
- `bof/include/beacon_api.h` -- 6 direct, 6 total dependents
- `bof/include/syscalls.h` -- 6 direct, 6 total dependents
- `include/beacon_common.h` -- 6 direct, 6 total dependents
- `include/aes.h` -- 3 direct, 3 total dependents
- `include/aes_cfb.h` -- 3 direct, 3 total dependents
- `include/bw_io.h` -- 3 direct, 3 total dependents
- `include/bw_stealth.h` -- 3 direct, 3 total dependents

## Hotspots (complexity + centrality)

- `c2/server.py` -- complexity: 0.3, centrality: 1.0, combined: 0.7
- `legacy/beacon_p2p.c` -- complexity: 0.4, centrality: 0.7, combined: 0.6
- `legacy/beacon5.c` -- complexity: 0.4, centrality: 0.7, combined: 0.6
- `cJSON.c` -- complexity: 1.0, centrality: 0.2, combined: 0.5
- `include/cJSON.c` -- complexity: 1.0, centrality: 0.2, combined: 0.5
- `include/beacon_common.c` -- complexity: 0.3, centrality: 0.7, combined: 0.5
- `legacy/beacon6.c` -- complexity: 0.3, centrality: 0.7, combined: 0.5
- `beacons/v4/beacon.c` -- complexity: 0.2, centrality: 0.7, combined: 0.5
- `legacy/beacon3.c` -- complexity: 0.2, centrality: 0.7, combined: 0.5
- `legacy/gopher_beacon.c` -- complexity: 0.2, centrality: 0.6, combined: 0.4

## Dataflow Issues (INFERRED, review each lead)

- `beacons/v1/beacon.c:80` `report_result` [UNCHECKED_ALLOC] `full_enc`: Result of allocator stored in `full_enc` is never checked against NULL.
- `beacons/v1/beacon.c:113` `execute_command` [UNCHECKED_ALLOC] `payload`: Result of allocator stored in `payload` is never checked against NULL.
- `beacons/v2/beacon.c:125` `report_result` [UNCHECKED_ALLOC] `full_enc`: Result of allocator stored in `full_enc` is never checked against NULL.
- `beacons/v2/beacon.c:158` `execute_command` [UNCHECKED_ALLOC] `payload`: Result of allocator stored in `payload` is never checked against NULL.
- `beacons/v3/beacon.c:118` `report_result` [UNCHECKED_ALLOC] `full_enc`: Result of allocator stored in `full_enc` is never checked against NULL.
- `beacons/v3/beacon.c:151` `execute_command` [UNCHECKED_ALLOC] `payload`: Result of allocator stored in `payload` is never checked against NULL.
- `beacons/v4/beacon.c:397` `execute_bof` [UNCHECKED_ALLOC] `payload`: Result of allocator stored in `payload` is never checked against NULL.
- `beacons/v4/beacon.c:428` `execute_bof` [UNCHECKED_ALLOC] `output`: Result of allocator stored in `output` is never checked against NULL.
- `bof/desktop_vnc/bof.c:742` `rfb_pointer_event` [DEAD_STORE] `x`: `x` assigned at line 742 but never read afterwards.
- `bof/desktop_vnc/bof.c:744` `rfb_pointer_event` [DEAD_STORE] `y`: `y` assigned at line 744 but never read afterwards.

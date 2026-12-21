# Concepts

Second-brain semantic layer: nouns map atomically to file sets (EXTRACTED); verbs aggregate structural edges (INFERRED).

| Concept | Files | Mentions | Top Files |
|---------|-------|----------|-----------|
| `mutants` | 74 | 75 | `mutants/src/async_i_o_for_beacon.c`, `mutants/src/beacon_common.c_extraction.c`, `mutants/src/beacon_heartbeat___health_endpoint.c`, `mutants/src/bof_api_versioning.c`, `mutants/src/bof_path_traversal_hardening.c` |
| `contract` | 68 | 76 | `c2/server.py`, `contract_agent.py`, `mutants/src/async_i_o_for_beacon.c`, `mutants/src/beacon_common.c_extraction.c`, `mutants/src/beacon_heartbeat___health_endpoint.c` |
| `generated` | 63 | 75 | `c2/server.py`, `include/config_autogen.c`, `include/config_py.py`, `include/config_py_autogen.py`, `mutants/src/async_i_o_for_beacon.c` |
| `include` | 60 | 113 | `bof/include/beacon_api.h`, `bof/include/syscalls.h`, `bof/suid_enum/bof.c`, `config/generate_parsers.py`, `include/aes.c` |
| `implementation` | 60 | 64 | `config/generate_parsers.py`, `contract_agent.py`, `mutants/src/async_i_o_for_beacon.c`, `mutants/src/beacon_common.c_extraction.c`, `mutants/src/beacon_heartbeat___health_endpoint.c` |
| `auto` | 60 | 61 | `c2/server.py`, `include/config_autogen.c`, `include/config_py_autogen.py`, `mutants/src/async_i_o_for_beacon.c`, `mutants/src/beacon_common.c_extraction.c` |
| `beacon` | 58 | 332 | `beacon.h`, `beacons/v1/beacon.c`, `beacons/v2/beacon.c`, `beacons/v3/beacon.c`, `beacons/v4/beacon.c` |
| `bof` | 57 | 238 | `beacons/v4/beacon.c`, `bof.c`, `bof/cat/bof.c`, `bof/cat/cat.c`, `bof/desktop_vnc/bof.c` |
| `process` | 52 | 54 | `c2/server.py`, `cJSON.c`, `contract_agent.py`, `include/async_i_o_for_beacon.h`, `include/beacon_common.h` |
| `config` | 36 | 271 | `c2/server.py`, `c2/stage_oneliner.sh`, `c2/stage_payload.py`, `config/generate_parsers.py`, `include/beacon_common.h` |
| `not` | 31 | 88 | `aes.c`, `bof/include/syscalls.h`, `c2/server.py`, `c2/stage_payload.py`, `cJSON.c` |
| `placeholder` | 31 | 31 | `mutants/tests/test_async_i_o_for_beacon.py`, `mutants/tests/test_async_i_o_for_beacon_c.c`, `mutants/tests/test_beacon_heartbeat___health_endpoint.py`, `mutants/tests/test_beacon_heartbeat___health_endpoint_c.c`, `mutants/tests/test_bof_api_versioning.py` |
| `output` | 30 | 155 | `beacon.h`, `beacons/v4/beacon.c`, `bof/cat/cat.c`, `bof/desktop_vnc/bof.c`, `bof/include/beacon_api.h` |
| `run` | 30 | 67 | `beacons/v4/beacon.c`, `c2/server.py`, `contract_agent.py`, `include/beacon_common.c`, `include/beacon_common.h` |
| `bdd` | 29 | 46 | `contract_agent.py`, `mutants/tests/test_async_i_o_for_beacon.py`, `mutants/tests/test_beacon_common.c_extraction.py`, `mutants/tests/test_beacon_heartbeat___health_endpoint.py`, `mutants/tests/test_bof_api_versioning.py` |
| `api` | 27 | 65 | `beacon.h`, `bof/desktop_vnc/bof.c`, `bof/include/beacon_api.h`, `bof/suid_enum/bof.c`, `include/beacon.h` |
| `key` | 26 | 164 | `aes.c`, `aes.h`, `bof/desktop_vnc/bof.c`, `c2/server.py`, `include/aes.c` |
| `derived` | 26 | 38 | `c2/server.py`, `c2/stage_payload.py`, `include/config_py.py`, `include/config_py_autogen.py`, `mutants/tests/test_async_i_o_for_beacon.py` |
| `style` | 25 | 32 | `c2/server.py`, `include/beacon_common.h`, `include/config.c`, `include/config_autogen.c`, `mutants/tests/test_async_i_o_for_beacon.py` |
| `aes` | 24 | 127 | `aes.c`, `aes.h`, `c2/server.py`, `c2/stage_payload.py`, `include/aes.c` |
| `get` | 24 | 72 | `aes.c`, `bof/is_sudo/is_sudo.c`, `c2/server.py`, `cJSON.c`, `cJSON.h` |
| `must` | 24 | 36 | `c2/server.py`, `c2/stage_oneliner.sh`, `include/beacon_common.c`, `include/beacon_common.h`, `include/config.c` |
| `fail` | 24 | 34 | `c2/server.py`, `cJSON.c`, `include/beacon_common.c`, `include/beacon_common.h`, `include/bw_loader.c` |
| `command` | 23 | 73 | `beacons/v1/beacon.c`, `beacons/v2/beacon.c`, `beacons/v3/beacon.c`, `beacons/v4/beacon.c`, `c2/server.py` |
| `build` | 23 | 71 | `beacons/v4/beacon.c`, `bof/desktop_vnc/bof.c`, `c2/server.py`, `cJSON.c`, `contract_agent.py` |
| `error` | 23 | 49 | `beacon.h`, `bof/include/beacon_api.h`, `cJSON.c`, `cJSON.h`, `include/beacon.h` |
| `server` | 22 | 98 | `bof/desktop_vnc/bof.c`, `c2/server.py`, `c2/stage_oneliner.sh`, `c2/stage_payload.py`, `include/beacon_common.h` |
| `decrypt` | 22 | 47 | `aes.c`, `aes.h`, `c2/server.py`, `gopher_c2.py`, `include/aes.c` |
| `encrypt` | 22 | 40 | `aes.c`, `aes.h`, `c2/server.py`, `gopher_c2.py`, `include/aes.c` |
| `fails` | 22 | 32 | `mutants/tests/test_async_i_o_for_beacon.py`, `mutants/tests/test_beacon_heartbeat___health_endpoint.py`, `mutants/tests/test_bof_api_versioning.py`, `mutants/tests/test_bof_path_traversal_hardening.py`, `mutants/tests/test_bof_streaming_(large_outputs).py` |
| `source` | 22 | 25 | `beacons/v1/beacon.c`, `beacons/v2/beacon.c`, `beacons/v3/beacon.c`, `beacons/v4/beacon.c`, `include/beacon_common.c` |
| `bsb` | 21 | 194 | `beacons/v4/beacon.c`, `bof/desktop_vnc/bof.c`, `bof/include/beacon_api.h`, `bof/include/syscalls.h`, `c2/server.py` |
| `return` | 21 | 129 | `bof/include/syscalls.h`, `c2/server.py`, `cJSON.c`, `contract_agent.py`, `include/beacon_common.c` |
| `client` | 21 | 46 | `bof/desktop_vnc/bof.c`, `c2/server.py`, `gopher_c2.py`, `include/beacon_common.c`, `include/beacon_common.h` |
| `path` | 20 | 84 | `bof/suid_enum/bof.c`, `c2/server.py`, `include/bof_path_traversal_hardening.h`, `include/config.h`, `include/config_autogen.h` |
| `elf` | 20 | 32 | `beacons/v4/beacon.c`, `c2/server.py`, `c2/stage_oneliner.sh`, `c2/stage_payload.py`, `include/beacon_common.c` |
| `json` | 19 | 220 | `c2/server.py`, `c2/stage_oneliner.sh`, `c2/stage_payload.py`, `cJSON.c`, `cJSON.h` |
| `size` | 19 | 71 | `aes.h`, `beacons/v2/beacon.c`, `bof/cat/cat.c`, `bof/include/syscalls.h`, `bof/is_sudo/is_sudo.c` |
| `bytes` | 19 | 65 | `aes.c`, `c2/server.py`, `cJSON.c`, `include/aes.c`, `include/aes_cfb.c` |
| `returns` | 19 | 59 | `bof/include/syscalls.h`, `c2/server.py`, `include/aes_cfb.c`, `include/beacon_common.c`, `include/beacon_common.h` |
| `load` | 19 | 55 | `beacons/v4/beacon.c`, `bof/desktop_vnc/bof.c`, `c2/server.py`, `config/generate_parsers.py`, `include/bw_loader.c` |
| `value` | 19 | 47 | `aes.c`, `bof/suid_enum/bof.c`, `cJSON.c`, `cJSON.h`, `include/aes.c` |
| `read` | 19 | 34 | `bof/cat/cat.c`, `bof/include/beacon_api.h`, `bof/include/syscalls.h`, `bof/is_sudo/is_sudo.c`, `bof/userenum/userenum.c` |
| `until` | 19 | 20 | `c2/server.py`, `mutants/tests/test_async_i_o_for_beacon.py`, `mutants/tests/test_beacon_heartbeat___health_endpoint.py`, `mutants/tests/test_bof_api_versioning.py`, `mutants/tests/test_bof_path_traversal_hardening.py` |
| `specification` | 19 | 19 | `mutants/tests/test_async_i_o_for_beacon.py`, `mutants/tests/test_beacon_common.c_extraction.py`, `mutants/tests/test_beacon_heartbeat___health_endpoint.py`, `mutants/tests/test_bof_api_versioning.py`, `mutants/tests/test_bof_path_traversal_hardening.py` |
| `null` | 18 | 82 | `bof/cat/cat.c`, `bof/is_sudo/is_sudo.c`, `bof/userenum/userenum.c`, `bof/whoami/whoami.c`, `cJSON.c` |
| `int` | 18 | 66 | `beacon.h`, `bof/desktop_vnc/bof.c`, `bof/include/beacon_api.h`, `bof/include/syscalls.h`, `cJSON.h` |
| `write` | 18 | 30 | `bof/include/syscalls.h`, `contract_agent.py`, `include/beacon_common.c`, `include/beacon_common.h`, `include/bw_io.c` |
| `printf` | 18 | 27 | `beacon.h`, `bof/cat/cat.c`, `bof/desktop_vnc/bof.c`, `bof/is_sudo/is_sudo.c`, `bof/userenum/userenum.c` |
| `file` | 18 | 25 | `bof/desktop_vnc/bof.c`, `c2/server.py`, `include/bw_io.c`, `include/bw_io.h`, `include/bw_loader.c` |

## Verb Edges

| Source | Verb | Target | Strength |
|--------|------|--------|----------|
| `contract` | `depends_on` | `include` | 1.00 |
| `generated` | `depends_on` | `include` | 0.93 |
| `auto` | `depends_on` | `include` | 0.89 |
| `implementation` | `depends_on` | `include` | 0.87 |
| `contract` | `depends_on` | `process` | 0.80 |
| `bof` | `depends_on` | `include` | 0.76 |
| `process` | `depends_on` | `include` | 0.76 |
| `generated` | `depends_on` | `process` | 0.71 |
| `implementation` | `depends_on` | `process` | 0.71 |
| `auto` | `depends_on` | `process` | 0.67 |
| `beacon` | `depends_on` | `include` | 0.67 |
| `mutants` | `depends_on` | `include` | 0.58 |
| `bof` | `depends_on` | `bsb` | 0.56 |
| `beacon` | `depends_on` | `bsb` | 0.51 |
| `config` | `depends_on` | `bsb` | 0.49 |
| `config` | `depends_on` | `load` | 0.49 |
| `config` | `depends_on` | `returns` | 0.49 |
| `source` | `depends_on` | `include` | 0.49 |
| `beacon` | `depends_on` | `returns` | 0.47 |
| `config` | `depends_on` | `key` | 0.47 |
| `mutants` | `depends_on` | `process` | 0.44 |
| `server` | `depends_on` | `bsb` | 0.44 |
| `beacon` | `depends_on` | `config` | 0.42 |
| `bof` | `depends_on` | `int` | 0.42 |
| `bof` | `depends_on` | `returns` | 0.42 |
| `command` | `depends_on` | `include` | 0.42 |
| `contract` | `depends_on` | `beacon` | 0.42 |
| `server` | `depends_on` | `returns` | 0.42 |
| `beacon` | `depends_on` | `bof` | 0.40 |
| `beacon` | `depends_on` | `server` | 0.40 |
| `bof` | `depends_on` | `error` | 0.40 |
| `bof` | `depends_on` | `read` | 0.40 |
| `bsb` | `depends_on` | `include` | 0.40 |
| `bytes` | `depends_on` | `include` | 0.40 |
| `must` | `depends_on` | `bsb` | 0.40 |
| `must` | `depends_on` | `config` | 0.40 |
| `must` | `depends_on` | `key` | 0.40 |
| `must` | `depends_on` | `returns` | 0.40 |
| `not` | `depends_on` | `bsb` | 0.40 |
| `not` | `depends_on` | `config` | 0.40 |
| `not` | `depends_on` | `key` | 0.40 |
| `not` | `depends_on` | `returns` | 0.40 |
| `server` | `depends_on` | `config` | 0.40 |
| `server` | `depends_on` | `load` | 0.40 |
| `beacon` | `consumes` | `error` | 0.38 |
| `beacon` | `depends_on` | `error` | 0.38 |
| `beacon` | `consumes` | `int` | 0.38 |
| `beacon` | `depends_on` | `process` | 0.38 |
| `bof` | `depends_on` | `beacon` | 0.38 |
| `config` | `depends_on` | `include` | 0.38 |

## Dialectic Prompts

- Thesis: `aes` centralizes 24 files; Antithesis: `bytes` pulls 19 files with 10 shared (Jaccard 0.30); Synthesis: should they merge, split by layer, or keep `depends_on` explicit?
- Thesis: `aes` centralizes 24 files; Antithesis: `client` pulls 21 files with 11 shared (Jaccard 0.32); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `aes` centralizes 24 files; Antithesis: `decrypt` pulls 22 files with 19 shared (Jaccard 0.70); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `aes` centralizes 24 files; Antithesis: `encrypt` pulls 22 files with 18 shared (Jaccard 0.64); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `aes` centralizes 24 files; Antithesis: `get` pulls 24 files with 12 shared (Jaccard 0.33); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `aes` centralizes 24 files; Antithesis: `key` pulls 26 files with 13 shared (Jaccard 0.35); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `aes` centralizes 24 files; Antithesis: `returns` pulls 19 files with 10 shared (Jaccard 0.30); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `aes` centralizes 24 files; Antithesis: `write` pulls 18 files with 10 shared (Jaccard 0.31); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `api` centralizes 27 files; Antithesis: `bof` pulls 57 files with 20 shared (Jaccard 0.31); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `api` centralizes 27 files; Antithesis: `elf` pulls 20 files with 12 shared (Jaccard 0.34); Synthesis: should they merge, split by layer, or keep `bridges` explicit?

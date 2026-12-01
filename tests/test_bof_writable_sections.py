"""Regression coverage for writable BOF data and BSS sections."""

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

BOF_SOURCE = r"""
#include "beacon_api.h"

static int writable_value;

void go(char *args, int alen)
{
    (void)args;
    (void)alen;
    writable_value = 42;
    BeaconPrintf(CALLBACK_OUTPUT, "writable=%d\n", writable_value);
}
"""

HARNESS_SOURCE = r"""
#include "beacon_common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    FILE *handle = fopen(argv[1], "rb");
    if (!handle)
        return 3;
    fseek(handle, 0, SEEK_END);
    long size = ftell(handle);
    fseek(handle, 0, SEEK_SET);
    unsigned char *data = malloc((size_t)size);
    if (!data || fread(data, 1, (size_t)size, handle) != (size_t)size) {
        fclose(handle);
        free(data);
        return 4;
    }
    fclose(handle);
    if (bsb_output_init(4096) != 0) {
        free(data);
        return 5;
    }
    int out_len = 0;
    char *output = run_bof_and_capture(data, (uint32_t)size, (char *)"", 0, &out_len);
    int result = output && strstr(output, "writable=42") ? 0 : 1;
    if (output)
        fputs(output, stdout);
    free(output);
    free(data);
    bsb_output_cleanup();
    return result;
}
"""


def test_bof_bss_and_data_remain_writable(tmp_path):
    """Run a BOF that mutates a global after section protection is applied."""
    if shutil.which("gcc") is None:
        pytest.skip("gcc is required")
    bof_source = tmp_path / "writable.c"
    bof_object = tmp_path / "writable.x64.o"
    harness_source = tmp_path / "harness.c"
    harness_binary = tmp_path / "harness"
    bof_source.write_text(BOF_SOURCE, encoding="utf-8")
    harness_source.write_text(HARNESS_SOURCE, encoding="utf-8")
    include = ROOT / "bof" / "include"
    subprocess.run(
        [
            "gcc",
            "-c",
            "-fPIC",
            "-nostdlib",
            "-m64",
            "-O2",
            "-I",
            str(include),
            "-o",
            str(bof_object),
            str(bof_source),
        ],
        check=True,
        cwd=ROOT,
    )
    subprocess.run(
        [
            "gcc",
            "-std=gnu11",
            "-O2",
            "-g",
            "-rdynamic",
            "-I",
            str(ROOT / "include"),
            "-I",
            str(ROOT / "beacons" / "v1"),
            "-o",
            str(harness_binary),
            str(harness_source),
            str(ROOT / "include" / "config.c"),
            str(ROOT / "include" / "aes.c"),
            str(ROOT / "include" / "aes_cfb.c"),
            str(ROOT / "include" / "cJSON.c"),
            str(ROOT / "include" / "beacon_common.c"),
            "-lcurl",
            "-lssl",
            "-lcrypto",
        ],
        check=True,
        cwd=ROOT,
    )
    result = subprocess.run(
        [str(harness_binary), str(bof_object)],
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "writable=42" in result.stdout
